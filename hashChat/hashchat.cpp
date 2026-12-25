// hashChat — защищённый терминальный чат между двумя машинами.
// Один файл C++20 (MSVC, Windows): релей + клиент (полноэкранный TUI и построчный режим).
// Криптография: Monocypher 4.0.2 (vendor/monocypher.c): X25519, XChaCha20-Poly1305, BLAKE2b.
//
// Запуск без ручной сборки: hashchat.cmd (компилирует в кэш %LOCALAPPDATA%\hashchat и запускает).
// Сборка тестов: test.cmd. Подробности — в README.md.

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <condition_variable>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <exception>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "bcrypt.lib")

extern "C" {
#include "monocypher.h"
}

namespace hc {

// ===========================================================================
// Общие утилиты
// ===========================================================================

struct Error : std::runtime_error {
    using std::runtime_error::runtime_error;
};

[[noreturn]] inline void fail(const std::string& msg) { throw Error(msg); }

inline std::string fmt(const char* f, ...) {
    va_list ap;
    va_start(ap, f);
    va_list ap2;
    va_copy(ap2, ap);
    int n = std::vsnprintf(nullptr, 0, f, ap);
    va_end(ap);
    std::string out(n > 0 ? (size_t)n : 0, '\0');
    if (n > 0) std::vsnprintf(out.data(), (size_t)n + 1, f, ap2);
    va_end(ap2);
    return out;
}

inline void ensure_winsock() {
    static std::once_flag flag;
    std::call_once(flag, [] {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) fail("не удалось инициализировать Winsock");
    });
}

inline void ensure_console_cp() {
    static std::once_flag flag;
    std::call_once(flag, [] {
        SetConsoleOutputCP(CP_UTF8);
        SetConsoleCP(CP_UTF8);
    });
}

inline void fill_random(void* buf, size_t n) {
    if (n == 0) return;
    if (BCryptGenRandom(nullptr, (PUCHAR)buf, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        fail("системный генератор случайных чисел недоступен");
    }
}

inline void wipe(void* p, size_t n) { crypto_wipe(p, n); }

using u8 = uint8_t;
using Bytes = std::vector<u8>;

inline void wipe_bytes(Bytes& b) {
    if (!b.empty()) crypto_wipe(b.data(), b.size());
}
inline void wipe_string(std::string& s) {
    if (!s.empty()) crypto_wipe(s.data(), s.size());
}
template <size_t N>
using Arr = std::array<u8, N>;

// ===========================================================================
// Криптография: X25519 + BLAKE2b + XChaCha20-Poly1305 (Monocypher)
// ===========================================================================
//
// Рукопожатие (симметричное; роли Host/Guest назначает релей):
//   1. обе стороны шлют HELLO: версия(1) || флаги(1) || эфемерный X25519 pub(32);
//   2. shared  = X25519(свой эфемерный секрет, чужой эфемерный ключ);
//      transcript = BLAKE2b-256("hashchat/v1/transcript" || HELLO_host || HELLO_guest);
//   3. prk  = keyed-BLAKE2b-256(key = transcript, msg = shared || psk);
//      okm_i = keyed-BLAKE2b-256(key = prk, msg = "hashchat/v1/keys" || i), i = 1..4;
//      okm_1 = ключ Host→Guest, okm_2 = Guest→Host, okm_3/okm_4 — ключи подтверждения;
//   4. CONFIRM = keyed-BLAKE2b-256(key = свой ключ подтверждения, msg = transcript);
//      несовпадение = неверный код или вмешательство.
//
// Транспорт: XChaCha20-Poly1305, своё направление = свой ключ + 64-битный счётчик.
// Нонс (24 байта): 16 нулевых байт || counter BE(8). AAD = transcript.
// Открытый текст записи: u16 BE длина || тип(1) || данные || нули до кратности 64.

constexpr size_t PSK_LEN = 32;
constexpr size_t KEY_LEN = 32;
constexpr size_t HASH_LEN = 32;
constexpr size_t HELLO_LEN = 34;
constexpr size_t CONFIRM_LEN = 32;
constexpr size_t AEAD_TAG_LEN = 16;
constexpr size_t NONCE_LEN = 24;
constexpr size_t MAX_PLAINTEXT = 16000;
constexpr size_t PAD_BLOCK = 64;
constexpr u8 PROTOCOL_VERSION = 1;

enum class CryptoErrorKind { Protocol, Version, WeakKey, KeyMismatch, Decrypt, TooLong };

inline const char* crypto_error_text(CryptoErrorKind k) {
    switch (k) {
        case CryptoErrorKind::Protocol: return "нарушение протокола";
        case CryptoErrorKind::Version: return "несовместимая версия протокола";
        case CryptoErrorKind::WeakKey: return "недопустимый открытый ключ собеседника";
        case CryptoErrorKind::KeyMismatch:
            return "проверка ключа не пройдена: неверный код комнаты или вмешательство";
        case CryptoErrorKind::Decrypt:
            return "запись не прошла проверку подлинности (повреждение, повтор или подмена)";
        case CryptoErrorKind::TooLong: return "сообщение слишком длинное";
    }
    return "криптографическая ошибка";
}

struct CryptoError : Error {
    CryptoErrorKind kind;
    explicit CryptoError(CryptoErrorKind k) : Error(crypto_error_text(k)), kind(k) {}
};

enum class Role : u8 { Host = 0, Guest = 1 };

inline Arr<HASH_LEN> blake2b_256(const u8* msg, size_t len) {
    Arr<HASH_LEN> out{};
    crypto_blake2b(out.data(), out.size(), msg, len);
    return out;
}

inline Arr<HASH_LEN> blake2b_keyed_256(const u8* key, size_t key_len, const u8* msg, size_t len) {
    Arr<HASH_LEN> out{};
    crypto_blake2b_keyed(out.data(), out.size(), key, key_len, msg, len);
    return out;
}

inline bool is_all_zero(const u8* p, size_t n) {
    u8 acc = 0;
    for (size_t i = 0; i < n; ++i) acc |= p[i];
    return acc == 0;
}

// --- Транспортные ключи одного направления ---------------------------------

struct CipherState {
    Arr<KEY_LEN> key{};
    uint64_t counter = 0;

    CipherState() = default;
    explicit CipherState(const Arr<KEY_LEN>& k) : key(k) {}
    CipherState(const CipherState&) = delete;
    CipherState& operator=(const CipherState&) = delete;
    CipherState(CipherState&& o) noexcept : key(o.key), counter(o.counter) {
        crypto_wipe(o.key.data(), o.key.size());
        o.counter = 0;
    }
    CipherState& operator=(CipherState&& o) noexcept {
        if (this != &o) {
            crypto_wipe(key.data(), key.size());
            key = o.key;
            counter = o.counter;
            crypto_wipe(o.key.data(), o.key.size());
            o.counter = 0;
        }
        return *this;
    }
    ~CipherState() { crypto_wipe(key.data(), key.size()); }
};

// Открытый текст записи: u16 BE длина || тип(1) || данные || нули до кратности PAD_BLOCK.
// Длина включает тип и данные. Возвращает кадр целиком: 0x20 || шифротекст || тег.
Bytes seal_with(CipherState& state, const Arr<HASH_LEN>& aad, u8 kind, const u8* data, size_t len) {
    if (len > MAX_PLAINTEXT) throw CryptoError(CryptoErrorKind::TooLong);
    const size_t raw = 1 + len;
    const size_t padded = ((raw + PAD_BLOCK - 1) / PAD_BLOCK) * PAD_BLOCK;
    Bytes plain(2 + padded, 0);
    plain[0] = (u8)(raw >> 8);
    plain[1] = (u8)(raw & 0xff);
    plain[2] = kind;
    if (len) std::memcpy(plain.data() + 3, data, len);

    const uint64_t counter = state.counter;
    if (counter == UINT64_MAX) throw CryptoError(CryptoErrorKind::Protocol);
    Arr<NONCE_LEN> nonce{};
    for (int i = 0; i < 8; ++i) nonce[16 + i] = (u8)(counter >> (56 - 8 * i));

    Bytes frame(1 + plain.size() + AEAD_TAG_LEN);
    frame[0] = 0x20; // REC_DATA
    u8* ct = frame.data() + 1;
    u8* tag = ct + plain.size();
    crypto_aead_lock(ct, tag, state.key.data(), nonce.data(), aad.data(), aad.size(), plain.data(), plain.size());
    crypto_wipe(plain.data(), plain.size());
    crypto_wipe(nonce.data(), nonce.size());
    state.counter = counter + 1;
    return frame;
}

// Принимает кадр целиком (с байтом типа 0x20). Возвращает {тип, данные}.
std::pair<u8, std::string> open_with(CipherState& state, const Arr<HASH_LEN>& aad, const u8* frame, size_t frame_len) {
    if (frame_len < 1 + AEAD_TAG_LEN + 2 + PAD_BLOCK || frame[0] != 0x20) {
        throw CryptoError(CryptoErrorKind::Protocol);
    }
    const size_t ct_len = frame_len - 1 - AEAD_TAG_LEN; // длина шифротекста = длине открытого текста
    const size_t pt_len = ct_len;
    Bytes plain(pt_len);
    const uint8_t* ct = frame + 1;
    const uint8_t* tag = ct + ct_len;

    const uint64_t counter = state.counter;
    if (counter == UINT64_MAX) throw CryptoError(CryptoErrorKind::Protocol);
    Arr<NONCE_LEN> nonce{};
    for (int i = 0; i < 8; ++i) nonce[16 + i] = (u8)(counter >> (56 - 8 * i));

    int ok = crypto_aead_unlock(plain.data(), tag, state.key.data(), nonce.data(), aad.data(), aad.size(), ct, ct_len);
    crypto_wipe(nonce.data(), nonce.size());
    if (ok != 0) {
        crypto_wipe(plain.data(), plain.size());
        throw CryptoError(CryptoErrorKind::Decrypt);
    }
    // Счётчик сдвигается только после успешной проверки подлинности.
    state.counter = counter + 1;

    auto bad = [&]() -> std::pair<u8, std::string> {
        crypto_wipe(plain.data(), plain.size());
        throw CryptoError(CryptoErrorKind::Protocol);
    };
    if (pt_len < 2 + PAD_BLOCK || (pt_len - 2) % PAD_BLOCK != 0) return bad();
    const size_t raw = ((size_t)plain[0] << 8) | plain[1];
    if (raw < 1 || raw > 1 + MAX_PLAINTEXT || 2 + raw > pt_len) return bad();
    for (size_t i = 2 + raw; i < pt_len; ++i) if (plain[i] != 0) return bad();
    const u8 kind = plain[2];
    std::string data((const char*)plain.data() + 3, raw - 1);
    crypto_wipe(plain.data(), plain.size());
    return {kind, data};
}

// Ключи двух направлений до разделения по потокам.
struct TransportKeys {
    CipherState send;
    CipherState recv;
    Arr<HASH_LEN> aad{};

    TransportKeys() = default;
    TransportKeys(Arr<KEY_LEN> send_key, Arr<KEY_LEN> recv_key, const Arr<HASH_LEN>& transcript)
        : send(send_key), recv(recv_key), aad(transcript) {
        crypto_wipe(send_key.data(), send_key.size());
        crypto_wipe(recv_key.data(), recv_key.size());
    }
    TransportKeys(const TransportKeys&) = delete;
    TransportKeys& operator=(const TransportKeys&) = delete;
    TransportKeys(TransportKeys&&) noexcept = default;
    TransportKeys& operator=(TransportKeys&&) noexcept = default;
    ~TransportKeys() { crypto_wipe(aad.data(), aad.size()); }

    Bytes seal(u8 kind, const u8* data, size_t len) { return seal_with(send, aad, kind, data, len); }
    std::pair<u8, std::string> open(const u8* frame, size_t len) { return open_with(recv, aad, frame, len); }
    const Arr<HASH_LEN>& transcript() const { return aad; }
    void split(CipherState& out_send, CipherState& out_recv) {
        out_send = std::move(send);
        out_recv = std::move(recv);
    }
};

inline std::string format_fingerprint(const Arr<HASH_LEN>& transcript) {
    return fmt("%02X%02X-%02X%02X-%02X%02X-%02X%02X", transcript[0], transcript[1], transcript[2], transcript[3],
               transcript[4], transcript[5], transcript[6], transcript[7]);
}

// --- Рукопожатие ------------------------------------------------------------

class Handshake {
public:
    Handshake(Role role, const Arr<PSK_LEN>& psk) : role_(role), psk_(psk) {
        fill_random(secret_.data(), secret_.size());
        crypto_x25519_public_key(my_hello_.data() + 2, secret_.data());
        my_hello_[0] = PROTOCOL_VERSION;
        my_hello_[1] = 0; // флаги, зарезервировано
    }
    Handshake(const Handshake&) = delete;
    Handshake& operator=(const Handshake&) = delete;
    ~Handshake() {
        crypto_wipe(secret_.data(), secret_.size());
        crypto_wipe(psk_.data(), psk_.size());
        crypto_wipe(peer_confirm_key_.data(), peer_confirm_key_.size());
        if (has_transcript_) crypto_wipe(transcript_.data(), transcript_.size());
    }

    const Arr<HELLO_LEN>& hello() const { return my_hello_; }

    // Обрабатывает HELLO собеседника (без байта типа) и возвращает кадр CONFIRM
    // (0x11 || тег) для отправки.
    Bytes on_peer_hello(const u8* hello, size_t len) {
        if (peer_hello_seen_ || len != HELLO_LEN) throw CryptoError(CryptoErrorKind::Protocol);
        if (hello[0] != PROTOCOL_VERSION) throw CryptoError(CryptoErrorKind::Version);
        if (hello[1] != 0) throw CryptoError(CryptoErrorKind::Protocol);
        if (secret_used_) throw CryptoError(CryptoErrorKind::Protocol);
        secret_used_ = true;

        Arr<KEY_LEN> peer_pub{};
        std::memcpy(peer_pub.data(), hello + 2, 32);
        Arr<KEY_LEN> shared{};
        crypto_x25519(shared.data(), secret_.data(), peer_pub.data());
        crypto_wipe(secret_.data(), secret_.size());
        if (is_all_zero(shared.data(), shared.size())) {
            crypto_wipe(shared.data(), shared.size());
            throw CryptoError(CryptoErrorKind::WeakKey);
        }

        // Канонический порядок: HELLO хоста, затем HELLO гостя.
        const u8* host_hello = role_ == Role::Host ? my_hello_.data() : hello;
        const u8* guest_hello = role_ == Role::Host ? hello : my_hello_.data();
        Bytes th_input;
        th_input.reserve(20 + 2 * HELLO_LEN);
        const char* label = "hashchat/v1/transcript";
        th_input.insert(th_input.end(), label, label + std::strlen(label));
        th_input.insert(th_input.end(), host_hello, host_hello + HELLO_LEN);
        th_input.insert(th_input.end(), guest_hello, guest_hello + HELLO_LEN);
        Arr<HASH_LEN> transcript = blake2b_256(th_input.data(), th_input.size());

        // prk = keyed-BLAKE2b-256(key = transcript, msg = shared || psk)
        Arr<KEY_LEN * 2> ikm{};
        std::memcpy(ikm.data(), shared.data(), 32);
        std::memcpy(ikm.data() + 32, psk_.data(), 32);
        crypto_wipe(shared.data(), shared.size());
        Arr<HASH_LEN> prk = blake2b_keyed_256(transcript.data(), transcript.size(), ikm.data(), ikm.size());
        crypto_wipe(ikm.data(), ikm.size());

        // okm_i = keyed-BLAKE2b-256(key = prk, msg = "hashchat/v1/keys" || i)
        Arr<KEY_LEN> k_host_guest{}, k_guest_host{}, c_host{}, c_guest{};
        Arr<KEY_LEN>* blocks[4] = {&k_host_guest, &k_guest_host, &c_host, &c_guest};
        for (u8 i = 0; i < 4; ++i) {
            u8 msg[32];
            const char* info = "hashchat/v1/keys";
            std::memcpy(msg, info, 16);
            msg[16] = i + 1;
            *blocks[i] = blake2b_keyed_256(prk.data(), prk.size(), msg, 17);
        }
        crypto_wipe(prk.data(), prk.size());

        Arr<KEY_LEN> send_key{}, recv_key{}, own_confirm{}, peer_confirm{};
        if (role_ == Role::Host) {
            send_key = k_host_guest;
            recv_key = k_guest_host;
            own_confirm = c_host;
            peer_confirm = c_guest;
        } else {
            send_key = k_guest_host;
            recv_key = k_host_guest;
            own_confirm = c_guest;
            peer_confirm = c_host;
        }
        crypto_wipe(k_host_guest.data(), 32);
        crypto_wipe(k_guest_host.data(), 32);
        crypto_wipe(c_host.data(), 32);
        crypto_wipe(c_guest.data(), 32);

        Arr<HASH_LEN> tag = blake2b_keyed_256(own_confirm.data(), own_confirm.size(), transcript.data(), transcript.size());
        crypto_wipe(own_confirm.data(), own_confirm.size());
        Bytes frame;
        frame.reserve(1 + CONFIRM_LEN);
        frame.push_back(0x11); // REC_CONFIRM
        frame.insert(frame.end(), tag.begin(), tag.end());
        crypto_wipe(tag.data(), tag.size());

        transcript_ = transcript;
        has_transcript_ = true;
        peer_confirm_key_ = peer_confirm;
        peer_confirm_key_valid_ = true;
        crypto_wipe(peer_confirm.data(), peer_confirm.size());
        keys_.emplace(send_key, recv_key, transcript);
        peer_hello_seen_ = true;
        return frame;
    }

    // Проверяет CONFIRM собеседника (кадр целиком, с байтом типа).
    void on_peer_confirm(const u8* frame, size_t len) {
        if (established_ || len != 1 + CONFIRM_LEN || frame[0] != 0x11) throw CryptoError(CryptoErrorKind::Protocol);
        if (!has_transcript_ || !peer_confirm_key_valid_) throw CryptoError(CryptoErrorKind::Protocol);
        Arr<HASH_LEN> expected = blake2b_keyed_256(peer_confirm_key_.data(), peer_confirm_key_.size(), transcript_.data(),
                                                   transcript_.size());
        u8 diff = 0;
        for (size_t i = 0; i < HASH_LEN; ++i) diff |= (u8)(expected[i] ^ frame[1 + i]);
        crypto_wipe(expected.data(), expected.size());
        if (diff != 0) throw CryptoError(CryptoErrorKind::KeyMismatch);
        peer_confirm_key_valid_ = false;
        established_ = true;
    }

    // Забирает ключи транспорта. Доступно только после успешного CONFIRM.
    std::optional<TransportKeys> take_keys() {
        if (!established_) return std::nullopt;
        return std::move(keys_);
    }

private:
    Role role_;
    Arr<PSK_LEN> psk_{};
    Arr<KEY_LEN> secret_{};
    Arr<HELLO_LEN> my_hello_{};
    bool secret_used_ = false;
    bool peer_hello_seen_ = false;
    bool established_ = false;
    bool has_transcript_ = false;
    Arr<HASH_LEN> transcript_{};
    Arr<KEY_LEN> peer_confirm_key_{};
    bool peer_confirm_key_valid_ = false;
    std::optional<TransportKeys> keys_;
};

// ===========================================================================
// Протокол: кадры поверх TCP (SOCKET)
// ===========================================================================
// Кадр: u32 BE длина || payload, длина в 1..=MAX_FRAME_LEN.
// Управляющие кадры клиент <-> релей (релей их не пересылает встречной стороне):
//   CTRL_JOIN (0x01) || room_id[16]     клиент -> релей
//   CTRL_OK (0x02) || роль (0/1)        релей -> клиент
//   CTRL_PEER_JOINED (0x03)             релей -> клиент
//   CTRL_ERROR (0x04) || причина utf-8  релей -> клиент
//   CTRL_PEER_LEFT (0x05)               релей -> клиент
// Сквозные записи (релей пересылает непрозрачно), типы 0x10..=0x7F:
//   REC_HELLO (0x10) || версия(1) || флаги(1) || X25519 pub(32)
//   REC_CONFIRM (0x11) || keyed-BLAKE2b тег(32)
//   REC_DATA (0x20) || XChaCha20-Poly1305 шифротекст || тег(16)

constexpr size_t MAX_FRAME_LEN = 32 * 1024;
constexpr size_t ROOM_ID_LEN = 16;
constexpr u8 CTRL_JOIN = 0x01, CTRL_OK = 0x02, CTRL_PEER_JOINED = 0x03, CTRL_ERROR = 0x04, CTRL_PEER_LEFT = 0x05;
constexpr u8 REC_MIN = 0x10, REC_MAX = 0x7f, REC_HELLO = 0x10, REC_CONFIRM = 0x11, REC_DATA = 0x20;
constexpr u8 KIND_TEXT = 0x01, KIND_NICK = 0x02;

struct TimeoutError : Error {
    using Error::Error;
};

inline std::string wsa_error_text(int code) { return fmt("код Winsock %d", code); }

inline void send_all(SOCKET s, const u8* data, size_t len, const char* what) {
    size_t sent = 0;
    while (sent < len) {
        int n = ::send(s, (const char*)data + sent, (int)std::min<size_t>(len - sent, 1u << 20), 0);
        if (n == SOCKET_ERROR) {
            int err = WSAGetLastError();
            if (err == WSAEINTR) continue;
            if (err == WSAETIMEDOUT || err == WSAEWOULDBLOCK) throw TimeoutError("таймаут отправки");
            throw Error(fmt("%s: %s", what, wsa_error_text(err).c_str()));
        }
        sent += (size_t)n;
    }
}

// Читает ровно len байт. Возвращает false, если соединение чисто закрыто до первого байта.
inline bool recv_exact(SOCKET s, u8* data, size_t len, const char* what, bool& clean_eof) {
    clean_eof = false;
    size_t got = 0;
    while (got < len) {
        int n = ::recv(s, (char*)data + got, (int)std::min<size_t>(len - got, 1u << 20), 0);
        if (n == 0) {
            if (got == 0) {
                clean_eof = true;
                return false;
            }
            throw Error(fmt("%s: соединение закрыто посреди данных", what));
        }
        if (n == SOCKET_ERROR) {
            int err = WSAGetLastError();
            if (err == WSAEINTR) continue;
            if (err == WSAETIMEDOUT || err == WSAEWOULDBLOCK) throw TimeoutError("таймаут: собеседник не отвечает");
            throw Error(fmt("%s: %s", what, wsa_error_text(err).c_str()));
        }
        got += (size_t)n;
    }
    return true;
}

inline void write_frame(SOCKET s, const u8* payload, size_t len) {
    if (len == 0 || len > MAX_FRAME_LEN) throw Error("недопустимый размер кадра");
    Bytes buf(4 + len);
    buf[0] = (u8)(len >> 24);
    buf[1] = (u8)(len >> 16);
    buf[2] = (u8)(len >> 8);
    buf[3] = (u8)len;
    std::memcpy(buf.data() + 4, payload, len);
    send_all(s, buf.data(), buf.size(), "ошибка отправки в релей");
}
inline void write_frame(SOCKET s, const Bytes& payload) { write_frame(s, payload.data(), payload.size()); }

// Читает один кадр. nullopt — чистое закрытие соединения до начала кадра.
inline std::optional<Bytes> read_frame(SOCKET s, const char* what = "ошибка чтения от релея") {
    u8 hdr[4];
    bool eof = false;
    if (!recv_exact(s, hdr, 4, what, eof)) {
        if (eof) return std::nullopt;
        throw Error(what);
    }
    size_t len = ((size_t)hdr[0] << 24) | ((size_t)hdr[1] << 16) | ((size_t)hdr[2] << 8) | hdr[3];
    if (len == 0 || len > MAX_FRAME_LEN) throw Error("кадр недопустимой длины");
    Bytes payload(len);
    bool eof2 = false;
    recv_exact(s, payload.data(), len, what, eof2);
    return payload;
}

// ===========================================================================
// Код комнаты: hc1.<base64url>, группы по 8 символов через '.'
// Внутри: версия(1)=1 || len(1) || relay(utf-8) || room_id(16) || psk(32)
// ===========================================================================

constexpr u8 CODE_VERSION = 1;
constexpr size_t MAX_RELAY_LEN = 255;

struct CodeError : Error {
    using Error::Error;
};

inline std::string base64url_encode(const u8* data, size_t len) {
    static const char* tbl = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    out.reserve((len + 2) / 3 * 4);
    size_t i = 0;
    while (i + 3 <= len) {
        uint32_t v = ((uint32_t)data[i] << 16) | ((uint32_t)data[i + 1] << 8) | data[i + 2];
        out.push_back(tbl[(v >> 18) & 63]);
        out.push_back(tbl[(v >> 12) & 63]);
        out.push_back(tbl[(v >> 6) & 63]);
        out.push_back(tbl[v & 63]);
        i += 3;
    }
    if (len - i == 1) {
        uint32_t v = (uint32_t)data[i] << 16;
        out.push_back(tbl[(v >> 18) & 63]);
        out.push_back(tbl[(v >> 12) & 63]);
    } else if (len - i == 2) {
        uint32_t v = ((uint32_t)data[i] << 16) | ((uint32_t)data[i + 1] << 8);
        out.push_back(tbl[(v >> 18) & 63]);
        out.push_back(tbl[(v >> 12) & 63]);
        out.push_back(tbl[(v >> 6) & 63]);
    }
    return out;
}

inline int base64url_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}

inline bool base64url_decode(std::string_view in, Bytes& out) {
    out.clear();
    out.reserve(in.size() / 4 * 3 + 2);
    size_t full = in.size() / 4;
    for (size_t i = 0; i < full; ++i) {
        int a = base64url_val(in[i * 4]), b = base64url_val(in[i * 4 + 1]), c = base64url_val(in[i * 4 + 2]),
            d = base64url_val(in[i * 4 + 3]);
        if (a < 0 || b < 0 || c < 0 || d < 0) return false;
        uint32_t v = ((uint32_t)a << 18) | ((uint32_t)b << 12) | ((uint32_t)c << 6) | (uint32_t)d;
        out.push_back((u8)(v >> 16));
        out.push_back((u8)(v >> 8));
        out.push_back((u8)v);
    }
    size_t rem = in.size() % 4;
    const char* p = in.data() + full * 4;
    if (rem == 1) return false;
    if (rem == 2) {
        int a = base64url_val(p[0]), b = base64url_val(p[1]);
        if (a < 0 || b < 0 || (b & 0x0f) != 0) return false;
        out.push_back((u8)(((uint32_t)a << 2) | ((uint32_t)b >> 4)));
    } else if (rem == 3) {
        int a = base64url_val(p[0]), b = base64url_val(p[1]), c = base64url_val(p[2]);
        if (a < 0 || b < 0 || c < 0 || (c & 0x03) != 0) return false;
        uint32_t v = ((uint32_t)a << 12) | ((uint32_t)b << 6) | (uint32_t)c;
        out.push_back((u8)(v >> 10));
        out.push_back((u8)(v >> 2));
    }
    return true;
}

struct RoomCode {
    std::string relay;
    Arr<ROOM_ID_LEN> room_id{};
    Arr<PSK_LEN> psk{};

    RoomCode() = default;
    RoomCode(std::string relay_, const Arr<ROOM_ID_LEN>& room_, const Arr<PSK_LEN>& psk_)
        : relay(std::move(relay_)), room_id(room_), psk(psk_) {}
    RoomCode(const RoomCode&) = delete;
    RoomCode& operator=(const RoomCode&) = delete;
    RoomCode(RoomCode&& o) noexcept : relay(std::move(o.relay)), room_id(o.room_id), psk(o.psk) {
        crypto_wipe(o.psk.data(), o.psk.size());
    }
    RoomCode& operator=(RoomCode&& o) noexcept {
        if (this != &o) {
            wipe_string(relay);
            relay = std::move(o.relay);
            room_id = o.room_id;
            crypto_wipe(psk.data(), psk.size());
            psk = o.psk;
            crypto_wipe(o.psk.data(), o.psk.size());
        }
        return *this;
    }
    ~RoomCode() {
        crypto_wipe(psk.data(), psk.size());
        wipe_string(relay);
    }

    std::string encode() const {
        if (relay.empty() || relay.size() > MAX_RELAY_LEN) throw CodeError("в коде некорректный адрес релея");
        Bytes payload;
        payload.reserve(2 + relay.size() + ROOM_ID_LEN + PSK_LEN);
        payload.push_back(CODE_VERSION);
        payload.push_back((u8)relay.size());
        payload.insert(payload.end(), relay.begin(), relay.end());
        payload.insert(payload.end(), room_id.begin(), room_id.end());
        payload.insert(payload.end(), psk.begin(), psk.end());
        std::string enc = base64url_encode(payload.data(), payload.size());
        crypto_wipe(payload.data(), payload.size());
        std::string out = "hc1.";
        for (size_t i = 0; i < enc.size(); i += 8) {
            if (i > 0) out.push_back('.');
            out.append(enc, i, std::min<size_t>(8, enc.size() - i));
        }
        wipe_string(enc);
        return out;
    }

    static RoomCode decode(std::string_view input) {
        std::string cleaned;
        struct WipeStringGuard {
            std::string& s;
            ~WipeStringGuard() { wipe_string(s); }
        } cleaned_guard{cleaned};
        for (char c : input) {
            unsigned char u = (unsigned char)c;
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f') continue;
            cleaned.push_back(c);
        }
        if (cleaned.empty()) throw CodeError("код пустой");
        if (cleaned.rfind("hc1.", 0) != 0) throw CodeError("код должен начинаться с «hc1.»");
        // Точки — только разделители групп; '-' и '_' принадлежат алфавиту base64url.
        std::string rest;
        WipeStringGuard rest_guard{rest};
        for (size_t i = 4; i < cleaned.size(); ++i)
            if (cleaned[i] != '.') rest.push_back(cleaned[i]);
        Bytes raw;
        if (!base64url_decode(rest, raw)) throw CodeError("код повреждён или обрезан");
        struct WipeBytes {
            Bytes& b;
            ~WipeBytes() { crypto_wipe(b.data(), b.size()); }
        } wipe_raw{raw};
        if (raw.size() < 3 + ROOM_ID_LEN + PSK_LEN) throw CodeError("код повреждён или обрезан");
        if (raw[0] != CODE_VERSION) throw CodeError("неподдерживаемая версия кода");
        size_t relay_len = raw[1];
        if (relay_len == 0 || raw.size() != 2 + relay_len + ROOM_ID_LEN + PSK_LEN) {
            throw CodeError("код повреждён или обрезан");
        }
        std::string relay((const char*)raw.data() + 2, relay_len);
        for (unsigned char c : relay) {
            if (c < 0x20 || c == 0x7f || c == ' ') throw CodeError("в коде некорректный адрес релея");
        }
        Arr<ROOM_ID_LEN> room{};
        std::memcpy(room.data(), raw.data() + 2 + relay_len, ROOM_ID_LEN);
        Arr<PSK_LEN> psk{};
        std::memcpy(psk.data(), raw.data() + 2 + relay_len + ROOM_ID_LEN, PSK_LEN);
        RoomCode code(std::move(relay), room, psk);
        crypto_wipe(psk.data(), psk.size());
        return code;
    }
};

// ===========================================================================
// Текст: UTF-8, очистка от управляющих символов, ширина символов
// ===========================================================================

constexpr size_t MAX_MESSAGE_CHARS = 2000;
constexpr size_t MAX_NICK_CHARS = 24;

// Строгое декодирование одного UTF-8 символа. false — невалидная последовательность.
inline bool utf8_next(std::string_view s, size_t& pos, uint32_t& cp) {
    if (pos >= s.size()) return false;
    const unsigned char* p = (const unsigned char*)s.data() + pos;
    const size_t avail = s.size() - pos;
    unsigned char c = p[0];
    if (c < 0x80) {
        cp = c;
        pos += 1;
        return true;
    }
    size_t n;
    uint32_t v;
    if ((c & 0xE0) == 0xC0) {
        n = 2;
        v = c & 0x1F;
    } else if ((c & 0xF0) == 0xE0) {
        n = 3;
        v = c & 0x0F;
    } else if ((c & 0xF8) == 0xF0) {
        n = 4;
        v = c & 0x07;
    } else {
        return false;
    }
    if (avail < n) return false;
    for (size_t i = 1; i < n; ++i) {
        if ((p[i] & 0xC0) != 0x80) return false;
        v = (v << 6) | (p[i] & 0x3F);
    }
    if (n == 2 && v < 0x80) return false;
    if (n == 3 && v < 0x800) return false;
    if (n == 4 && v < 0x10000) return false;
    if (v > 0x10FFFF || (v >= 0xD800 && v <= 0xDFFF)) return false;
    cp = v;
    pos += n;
    return true;
}

inline void append_utf8(std::string& out, uint32_t cp) {
    if (cp < 0x80) {
        out.push_back((char)cp);
    } else if (cp < 0x800) {
        out.push_back((char)(0xC0 | (cp >> 6)));
        out.push_back((char)(0x80 | (cp & 0x3F)));
    } else if (cp < 0x10000) {
        out.push_back((char)(0xE0 | (cp >> 12)));
        out.push_back((char)(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back((char)(0x80 | (cp & 0x3F)));
    } else {
        out.push_back((char)(0xF0 | (cp >> 18)));
        out.push_back((char)(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back((char)(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back((char)(0x80 | (cp & 0x3F)));
    }
}

inline bool valid_utf8(std::string_view s) {
    size_t pos = 0;
    uint32_t cp;
    while (pos < s.size()) {
        if (!utf8_next(s, pos, cp)) return false;
    }
    return true;
}

inline bool is_bidi_control(uint32_t cp) {
    return (cp >= 0x202A && cp <= 0x202E) || (cp >= 0x2066 && cp <= 0x2069) || cp == 0x200E || cp == 0x200F ||
           cp == 0x061C;
}

inline bool is_control_cp(uint32_t cp) { return cp < 0x20 || (cp >= 0x7F && cp <= 0x9F); }

inline std::vector<uint32_t> utf8_codepoints(std::string_view s) {
    std::vector<uint32_t> cps;
    size_t pos = 0;
    uint32_t cp;
    while (pos < s.size() && utf8_next(s, pos, cp)) cps.push_back(cp);
    return cps;
}

// Управляющие символы и bidi-переопределения -> U+FFFD; таб -> пробел;
// перевод строки сохраняется только при allow_newlines; не длиннее max_chars символов.
inline std::string sanitize(std::string_view s, size_t max_chars, bool allow_newlines) {
    std::string out;
    out.reserve(std::min<size_t>(s.size(), max_chars * 2));
    size_t pos = 0, count = 0;
    uint32_t cp;
    while (pos < s.size() && count < max_chars && utf8_next(s, pos, cp)) {
        ++count;
        if (cp == '\n') {
            out.push_back(allow_newlines ? '\n' : ' ');
        } else if (cp == '\t') {
            out.push_back(' ');
        } else if (is_control_cp(cp) || is_bidi_control(cp)) {
            append_utf8(out, 0xFFFD);
        } else {
            append_utf8(out, cp);
        }
    }
    return out;
}

inline bool cp_is_space(uint32_t cp) { return cp == ' ' || cp == '\t' || cp == '\r' || cp == '\n' || cp == '\v' || cp == '\f'; }

inline std::string trim_ascii(std::string_view s) {
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) ++a;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n')) --b;
    return std::string(s.substr(a, b - a));
}

// Проверяет и нормализует ник; при отказе возвращает текст ошибки в err.
inline std::optional<std::string> validate_nick(std::string_view raw, std::string& err) {
    size_t a = 0, b = raw.size();
    while (a < b && (raw[a] == ' ' || raw[a] == '\t' || raw[a] == '\r' || raw[a] == '\n')) ++a;
    while (b > a && (raw[b - 1] == ' ' || raw[b - 1] == '\t' || raw[b - 1] == '\r' || raw[b - 1] == '\n')) --b;
    std::string_view t = raw.substr(a, b - a);
    if (t.empty()) {
        err = "ник не может быть пустым";
        return std::nullopt;
    }
    if (!valid_utf8(t)) {
        err = "ник не в кодировке UTF-8";
        return std::nullopt;
    }
    size_t pos = 0, count = 0;
    uint32_t cp;
    while (pos < t.size()) {
        utf8_next(t, pos, cp);
        ++count;
        if (is_control_cp(cp) || is_bidi_control(cp)) {
            err = "в нике есть управляющие символы";
            return std::nullopt;
        }
    }
    if (count > MAX_NICK_CHARS) {
        err = fmt("ник длиннее %zu символов", MAX_NICK_CHARS);
        return std::nullopt;
    }
    return std::string(t);
}

inline std::string clamp_message(std::string_view s) {
    std::string out;
    size_t pos = 0, count = 0;
    uint32_t cp;
    while (pos < s.size() && count < MAX_MESSAGE_CHARS && utf8_next(s, pos, cp)) {
        append_utf8(out, cp);
        ++count;
    }
    return out;
}

// Ширина символа в терминале (упрощённый wcwidth): 0 — комбинирующие, 2 — широкие, 1 — остальные.
inline int cp_width(uint32_t cp) {
    if (cp == 0) return 0;
    if (is_control_cp(cp)) return 0;
    struct Range { uint32_t lo, hi; };
    static const Range zero[] = {
        // комбинирующие и форматирующие
        {0x0300, 0x036F}, {0x0483, 0x0489}, {0x0591, 0x05BD}, {0x05BF, 0x05BF}, {0x05C1, 0x05C2}, {0x05C4, 0x05C5},
        {0x05C7, 0x05C7}, {0x0610, 0x061A}, {0x064B, 0x065F}, {0x0670, 0x0670}, {0x06D6, 0x06DC}, {0x06DF, 0x06E4},
        {0x06E7, 0x06E8}, {0x06EA, 0x06ED}, {0x0711, 0x0711}, {0x0730, 0x074A}, {0x07A6, 0x07B0}, {0x07EB, 0x07F3},
        {0x0816, 0x082D}, {0x0859, 0x085B}, {0x08D3, 0x0902}, {0x093A, 0x093A}, {0x093C, 0x093C}, {0x0941, 0x0948},
        {0x094D, 0x094D}, {0x0951, 0x0957}, {0x0962, 0x0963}, {0x0981, 0x0981}, {0x09BC, 0x09BC}, {0x09C1, 0x09C4},
        {0x09CD, 0x09CD}, {0x09E2, 0x09E3}, {0x0A01, 0x0A02}, {0x0A3C, 0x0A3C}, {0x0A41, 0x0A42}, {0x0A47, 0x0A48},
        {0x0A4B, 0x0A4D}, {0x0A51, 0x0A51}, {0x0A70, 0x0A71}, {0x0A75, 0x0A75}, {0x0ABC, 0x0ABC}, {0x0AC1, 0x0AC5},
        {0x0AC7, 0x0AC8}, {0x0ACD, 0x0ACD}, {0x0B3C, 0x0B3C}, {0x0B3F, 0x0B3F}, {0x0B41, 0x0B44}, {0x0B4D, 0x0B4D},
        {0x0B56, 0x0B56}, {0x0BC0, 0x0BC0}, {0x0BCD, 0x0BCD}, {0x0C3E, 0x0C40}, {0x0C46, 0x0C48}, {0x0C4A, 0x0C4D},
        {0x0CBC, 0x0CBC}, {0x0CCC, 0x0CCD}, {0x0D41, 0x0D44}, {0x0D4D, 0x0D4D}, {0x0DCA, 0x0DCA}, {0x0DD2, 0x0DD4},
        {0x0DD6, 0x0DD6}, {0x0E31, 0x0E31}, {0x0E34, 0x0E3A}, {0x0E47, 0x0E4E}, {0x0EB1, 0x0EB1}, {0x0EB4, 0x0EB9},
        {0x0EBB, 0x0EBC}, {0x0EC8, 0x0ECD}, {0x0F18, 0x0F19}, {0x0F35, 0x0F35}, {0x0F37, 0x0F37}, {0x0F39, 0x0F39},
        {0x0F71, 0x0F7E}, {0x0F80, 0x0F84}, {0x0F86, 0x0F87}, {0x0F8D, 0x0F97}, {0x0F99, 0x0FBC}, {0x0FC6, 0x0FC6},
        {0x135D, 0x135F}, {0x1712, 0x1714}, {0x1732, 0x1734}, {0x1752, 0x1753}, {0x1772, 0x1773}, {0x17B4, 0x17B5},
        {0x17B7, 0x17BD}, {0x17C6, 0x17C6}, {0x17C9, 0x17D3}, {0x17DD, 0x17DD}, {0x180B, 0x180E}, {0x1885, 0x1886},
        {0x18A9, 0x18A9}, {0x1920, 0x1922}, {0x1927, 0x1928}, {0x1932, 0x1932}, {0x1939, 0x193B}, {0x1A17, 0x1A18},
        {0x1A1B, 0x1A1B}, {0x1A56, 0x1A56}, {0x1A58, 0x1A5E}, {0x1A60, 0x1A60}, {0x1A62, 0x1A62}, {0x1A65, 0x1A6C},
        {0x1A73, 0x1A7C}, {0x1A7F, 0x1A7F}, {0x1AB0, 0x1ABE}, {0x1B00, 0x1B03}, {0x1B34, 0x1B34}, {0x1B36, 0x1B3A},
        {0x1B3C, 0x1B3C}, {0x1B42, 0x1B42}, {0x1B6B, 0x1B73}, {0x1B80, 0x1B81}, {0x1BA2, 0x1BA5}, {0x1BA8, 0x1BA9},
        {0x1BAB, 0x1BAD}, {0x1BE6, 0x1BE6}, {0x1BE8, 0x1BE9}, {0x1BED, 0x1BED}, {0x1BEF, 0x1BF1}, {0x1C2C, 0x1C33},
        {0x1C36, 0x1C37}, {0x1CD0, 0x1CD2}, {0x1CD4, 0x1CE0}, {0x1CE2, 0x1CE8}, {0x1CED, 0x1CED}, {0x1CF4, 0x1CF4},
        {0x1CF8, 0x1CF9}, {0x1DC0, 0x1DFF}, {0x200B, 0x200F}, {0x202A, 0x202E}, {0x2060, 0x2064}, {0x2066, 0x206F},
        {0x20D0, 0x20F0}, {0x2CEF, 0x2CF1}, {0x2D7F, 0x2D7F}, {0x2DE0, 0x2DFF}, {0x302A, 0x302D}, {0x3099, 0x309A},
        {0xA66F, 0xA672}, {0xA674, 0xA67D}, {0xA69E, 0xA69F}, {0xA6F0, 0xA6F1}, {0xA802, 0xA802}, {0xA806, 0xA806},
        {0xA80B, 0xA80B}, {0xA825, 0xA826}, {0xA8C4, 0xA8C5}, {0xA8E0, 0xA8F1}, {0xA926, 0xA92D}, {0xA947, 0xA951},
        {0xA980, 0xA982}, {0xA9B3, 0xA9B3}, {0xA9B6, 0xA9B9}, {0xA9BC, 0xA9BC}, {0xA9E5, 0xA9E5}, {0xAA29, 0xAA2E},
        {0xAA31, 0xAA32}, {0xAA35, 0xAA36}, {0xAA43, 0xAA43}, {0xAA4C, 0xAA4C}, {0xAA7C, 0xAA7C}, {0xAAB0, 0xAAB0},
        {0xAAB2, 0xAAB4}, {0xAAB7, 0xAAB8}, {0xAABE, 0xAABF}, {0xAAC1, 0xAAC1}, {0xAAEC, 0xAAED}, {0xAAF6, 0xAAF6},
        {0xABE5, 0xABE5}, {0xABE8, 0xABE8}, {0xABED, 0xABED}, {0xFB1E, 0xFB1E}, {0xFE00, 0xFE0F}, {0xFE20, 0xFE2F},
        {0xFEFF, 0xFEFF}, {0xFFF9, 0xFFFB}, {0x101FD, 0x101FD}, {0x102E0, 0x102E0}, {0x10376, 0x1037A},
        {0x10A01, 0x10A0F}, {0x10A38, 0x10A3A}, {0x11001, 0x11001}, {0x11038, 0x11046}, {0x1107F, 0x11081},
        {0x110B3, 0x110B6}, {0x110B9, 0x110BA}, {0x11100, 0x11102}, {0x11127, 0x11134}, {0x11173, 0x11173},
        {0x11180, 0x11181}, {0x111B6, 0x111BE}, {0x1D167, 0x1D169}, {0x1D17B, 0x1D182}, {0x1D185, 0x1D18B},
        {0x1D1AA, 0x1D1AD}, {0x1D242, 0x1D244}, {0x1DA00, 0x1DA36}, {0x1DA3B, 0x1DA6C}, {0x1DA75, 0x1DA75},
        {0x1DA84, 0x1DA84}, {0x1DA9B, 0x1DAAF}, {0x1E000, 0x1E02A}, {0x1E8D0, 0x1E8D6}, {0x1E944, 0x1E94A},
        {0xE0001, 0xE0001}, {0xE0020, 0xE007F}, {0xE0100, 0xE01EF},
    };
    static const Range wide[] = {
        {0x1100, 0x115F}, {0x231A, 0x231B}, {0x2329, 0x232A}, {0x23E9, 0x23EC}, {0x23F0, 0x23F0}, {0x23F3, 0x23F3},
        {0x25FD, 0x25FE}, {0x2614, 0x2615}, {0x2648, 0x2653}, {0x267F, 0x267F}, {0x2693, 0x2693}, {0x26A1, 0x26A1},
        {0x26AA, 0x26AB}, {0x26BD, 0x26BE}, {0x26C4, 0x26C5}, {0x26CE, 0x26CE}, {0x26D4, 0x26D4}, {0x26EA, 0x26EA},
        {0x26F2, 0x26F3}, {0x26F5, 0x26F5}, {0x26FA, 0x26FA}, {0x26FD, 0x26FD}, {0x2705, 0x2705}, {0x270A, 0x270B},
        {0x2728, 0x2728}, {0x274C, 0x274C}, {0x274E, 0x274E}, {0x2753, 0x2755}, {0x2757, 0x2757}, {0x2795, 0x2797},
        {0x27B0, 0x27B0}, {0x27BF, 0x27BF}, {0x2B1B, 0x2B1C}, {0x2B50, 0x2B50}, {0x2B55, 0x2B55}, {0x2E80, 0x2E99},
        {0x2E9B, 0x2EF3}, {0x2F00, 0x2FD5}, {0x2FF0, 0x2FFB}, {0x3000, 0x303E}, {0x3041, 0x3096}, {0x3099, 0x30FF},
        {0x3105, 0x312D}, {0x3131, 0x318E}, {0x3190, 0x31BA}, {0x31C0, 0x31E3}, {0x31F0, 0x321E}, {0x3220, 0x3247},
        {0x3250, 0x32FE}, {0x3300, 0x4DBF}, {0x4E00, 0xA48C}, {0xA490, 0xA4C6}, {0xA960, 0xA97C}, {0xAC00, 0xD7A3},
        {0xF900, 0xFAFF}, {0xFE10, 0xFE19}, {0xFE30, 0xFE52}, {0xFE54, 0xFE66}, {0xFE68, 0xFE6B}, {0xFF01, 0xFF60},
        {0xFFE0, 0xFFE6}, {0x16FE0, 0x16FE1}, {0x17000, 0x187F1}, {0x18800, 0x18AF2}, {0x1B000, 0x1B11E},
        {0x1B170, 0x1B2FB}, {0x1F004, 0x1F004}, {0x1F0CF, 0x1F0CF}, {0x1F18E, 0x1F18E}, {0x1F191, 0x1F19A},
        {0x1F200, 0x1F202}, {0x1F210, 0x1F23B}, {0x1F240, 0x1F248}, {0x1F250, 0x1F251}, {0x1F260, 0x1F265},
        {0x1F300, 0x1F320}, {0x1F32D, 0x1F335}, {0x1F337, 0x1F37C}, {0x1F37E, 0x1F393}, {0x1F3A0, 0x1F3CA},
        {0x1F3CF, 0x1F3D3}, {0x1F3E0, 0x1F3F0}, {0x1F3F4, 0x1F3F4}, {0x1F3F8, 0x1F43E}, {0x1F440, 0x1F440},
        {0x1F442, 0x1F4FC}, {0x1F4FF, 0x1F53D}, {0x1F54B, 0x1F54E}, {0x1F550, 0x1F567}, {0x1F57A, 0x1F57A},
        {0x1F595, 0x1F596}, {0x1F5A4, 0x1F5A4}, {0x1F5FB, 0x1F64F}, {0x1F680, 0x1F6C5}, {0x1F6CC, 0x1F6CC},
        {0x1F6D0, 0x1F6D2}, {0x1F6EB, 0x1F6EC}, {0x1F6F4, 0x1F6F9}, {0x1F910, 0x1F93E}, {0x1F940, 0x1F970},
        {0x1F973, 0x1F976}, {0x1F97A, 0x1F97A}, {0x1F97C, 0x1F9A2}, {0x1F9B0, 0x1F9B9}, {0x1F9C0, 0x1F9C2},
        {0x1F9D0, 0x1F9FF}, {0x20000, 0x2FFFD}, {0x30000, 0x3FFFD},
    };
    auto in = [cp](const Range* r, size_t n) {
        size_t lo = 0, hi = n;
        while (lo < hi) {
            size_t mid = (lo + hi) / 2;
            if (cp < r[mid].lo) hi = mid;
            else if (cp > r[mid].hi) lo = mid + 1;
            else return true;
        }
        return false;
    };
    if (in(zero, sizeof(zero) / sizeof(zero[0]))) return 0;
    if (in(wide, sizeof(wide) / sizeof(wide[0]))) return 2;
    return 1;
}

inline size_t display_width(std::string_view s) {
    size_t w = 0, pos = 0;
    uint32_t cp;
    while (pos < s.size() && utf8_next(s, pos, cp)) w += (size_t)cp_width(cp);
    return w;
}

// ===========================================================================
// Релей: сводит два соединения в комнату и пересылает кадры 0x10..=0x7F как
// непрозрачные байты. Ключей у релея нет. Комната одноразовая; третий лишний
// получает room_full. Очередь на соединение ограничена (256 кадров).
// ===========================================================================

constexpr size_t RELAY_OUTBOX_CAPACITY = 256;
constexpr DWORD RELAY_WRITE_TIMEOUT_MS = 30000;

// Очередь исходящих кадров одного соединения. Пишет отдельный поток-писатель:
// он единственный владелец операции closesocket() для этого сокета.
struct Outbox {
    std::mutex m;
    std::condition_variable cv;
    std::deque<Bytes> q;
    bool close_requested = false;

    Outbox() = default;
    Outbox(const Outbox&) = delete;
    Outbox& operator=(const Outbox&) = delete;
    ~Outbox() {
        std::lock_guard<std::mutex> lk(m);
        for (auto& f : q) wipe_bytes(f);
        q.clear();
    }

    bool try_push(Bytes frame) {
        std::lock_guard<std::mutex> lk(m);
        if (close_requested || q.size() >= RELAY_OUTBOX_CAPACITY) {
            wipe_bytes(frame);
            return false;
        }
        q.push_back(std::move(frame));
        cv.notify_one();
        return true;
    }

    // Кладёт PEER_LEFT (если помещается) и просит писателя закрыть соединение
    // после отправки всего, что уже накопилось в очереди.
    void notify_left_and_close(Bytes left_frame) {
        std::lock_guard<std::mutex> lk(m);
        if (close_requested) return;
        if (q.size() < RELAY_OUTBOX_CAPACITY) q.push_back(std::move(left_frame));
        close_requested = true;
        cv.notify_one();
    }

    void request_close() {
        std::lock_guard<std::mutex> lk(m);
        close_requested = true;
        cv.notify_one();
    }

    // true — выдан очередной кадр; false — очередь пуста и запрошено закрытие.
    bool next(Bytes& out) {
        std::unique_lock<std::mutex> lk(m);
        cv.wait(lk, [&] { return !q.empty() || close_requested; });
        if (q.empty()) return false;
        out = std::move(q.front());
        wipe_bytes(q.front());
        q.pop_front();
        return true;
    }
};

struct RelaySlot {
    uint64_t conn_id = 0;
    std::shared_ptr<Outbox> outbox;
};

struct RelayRoom {
    // 0 — хост (пришёл первым), 1 — гость.
    std::optional<RelaySlot> slots[2];
};

using RoomKey = std::string; // 16 произвольных байт
using RoomMap = std::unordered_map<RoomKey, RelayRoom>;

struct RelayShared {
    std::mutex m;
    RoomMap rooms;
    uint64_t next_conn_id = 1;
};

inline Bytes control_frame(u8 kind) { return Bytes{kind}; }

inline Bytes error_frame(const char* reason) {
    Bytes f{CTRL_ERROR};
    f.insert(f.end(), reason, reason + std::strlen(reason));
    return f;
}

// Вызывается под замком карты. Удаляет комнату и просит оставшегося участника
// (если он не leaver_role) завершить работу: его писатель дошлёт PEER_LEFT и
// закроет сокет, после чего обработчик выйдет из блокирующего чтения.
inline void close_room(RoomMap& rooms, const RoomKey& key, int leaver_role) {
    auto it = rooms.find(key);
    if (it == rooms.end()) return;
    RelayRoom room = std::move(it->second);
    auto node = rooms.extract(it);
    if (!node.empty()) {
        RoomKey& k = node.key();
        crypto_wipe(k.data(), k.size());
    }
    for (int role = 0; role < 2; ++role) {
        if (room.slots[role] && role != leaver_role) {
            room.slots[role]->outbox->notify_left_and_close(control_frame(CTRL_PEER_LEFT));
        }
    }
}

inline void relay_writer(SOCKET s, std::shared_ptr<Outbox> outbox) {
    DWORD tv = RELAY_WRITE_TIMEOUT_MS;
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char*)&tv, sizeof(tv));
    try {
        Bytes frame;
        while (outbox->next(frame)) {
            write_frame(s, frame);
            wipe_bytes(frame);
        }
    } catch (const std::exception&) {
        // ошибка записи/таймаут — закрываем соединение
    }
    shutdown(s, SD_BOTH);
    closesocket(s);
}

inline void relay_conn_loop(SOCKET s, const std::shared_ptr<Outbox>& outbox, RelayShared& shared, uint64_t conn_id) {
    std::optional<std::pair<RoomKey, int>> membership;
    try {
        for (;;) {
            auto frame_opt = read_frame(s);
            if (!frame_opt) break;
            Bytes& frame = *frame_opt;
            if (frame.empty()) break;
            const u8 kind = frame[0];
            if (!membership) {
                if (kind != CTRL_JOIN || frame.size() != 1 + ROOM_ID_LEN) {
                    outbox->try_push(error_frame("bad_request"));
                    break;
                }
                RoomKey key((const char*)frame.data() + 1, ROOM_ID_LEN);
                // Всё, что кладётся в очереди, делается под замком карты: иначе
                // HELLO хоста мог бы обогнать OK гостя.
                std::lock_guard<std::mutex> lk(shared.m);
                auto it = shared.rooms.find(key);
                int role;
                if (it != shared.rooms.end()) {
                    RelayRoom& room = it->second;
                    if (room.slots[1]) {
                        outbox->try_push(error_frame("room_full"));
                        break;
                    }
                    room.slots[1] = RelaySlot{conn_id, outbox};
                    bool own_ok = outbox->try_push(Bytes{CTRL_OK, 1}) && outbox->try_push(control_frame(CTRL_PEER_JOINED));
                    // Хост получает PEER_JOINED только после того, как гостю уже
                    // поставлены в очередь OK и PEER_JOINED.
                    bool host_ok = own_ok && room.slots[0] && room.slots[0]->outbox->try_push(control_frame(CTRL_PEER_JOINED));
                    if (!host_ok) {
                        close_room(shared.rooms, key, -1);
                        break;
                    }
                    role = 1;
                } else {
                    RelayRoom room;
                    room.slots[0] = RelaySlot{conn_id, outbox};
                    shared.rooms.emplace(key, std::move(room));
                    if (!outbox->try_push(Bytes{CTRL_OK, 0})) {
                        close_room(shared.rooms, key, -1);
                        break;
                    }
                    role = 0;
                }
                membership = std::make_pair(std::move(key), role);
            } else {
                if (kind < REC_MIN || kind > REC_MAX) break;
                const RoomKey& key = membership->first;
                const int role = membership->second;
                std::lock_guard<std::mutex> lk(shared.m);
                auto it = shared.rooms.find(key);
                if (it == shared.rooms.end()) break;
                RelayRoom& room = it->second;
                if (!room.slots[role] || room.slots[role]->conn_id != conn_id) break;
                bool forwarded = room.slots[role ^ 1] && room.slots[role ^ 1]->outbox->try_push(std::move(frame));
                if (!forwarded) {
                    // Встречная сторона исчезла или не успевает читать.
                    close_room(shared.rooms, key, role);
                    break;
                }
            }
        }
    } catch (const std::exception&) {
        // ошибка чтения, таймаут или нарушение кадрирования — закрываем соединение
    }
    if (membership) {
        std::lock_guard<std::mutex> lk(shared.m);
        auto it = shared.rooms.find(membership->first);
        if (it != shared.rooms.end()) {
            RelayRoom& room = it->second;
            const int role = membership->second;
            if (room.slots[role] && room.slots[role]->conn_id == conn_id) close_room(shared.rooms, membership->first, role);
        }
    }
    outbox->request_close();
}

inline void relay_handle_conn(SOCKET s, std::shared_ptr<RelayShared> shared, uint64_t conn_id) {
    int one = 1;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char*)&one, sizeof(one));
    auto outbox = std::make_shared<Outbox>();
    std::thread writer(relay_writer, s, outbox);
    relay_conn_loop(s, outbox, *shared, conn_id);
    writer.join(); // писатель дошлёт очередь, закроет сокет и завершится
}

// Разбор "host:port", "[::1]:port", ":port".
inline bool split_host_port(std::string_view s, std::string& host, std::string& port) {
    if (s.empty()) return false;
    if (s[0] == '[') {
        size_t close = s.find(']');
        if (close == std::string_view::npos || close + 1 >= s.size() || s[close + 1] != ':') return false;
        host = std::string(s.substr(1, close - 1));
        port = std::string(s.substr(close + 2));
    } else {
        size_t colon = s.rfind(':');
        if (colon == std::string_view::npos) return false;
        host = std::string(s.substr(0, colon));
        port = std::string(s.substr(colon + 1));
    }
    if (port.empty() || port.size() > 5) return false;
    for (char c : port)
        if (c < '0' || c > '9') return false;
    int p = std::atoi(port.c_str());
    if (p < 0 || p > 65535) return false;
    return true;
}

struct Relay {
    std::string addr; // "host:port", где port — фактический порт слушателя
};

inline Relay start_relay(const std::string& listen) {
    ensure_winsock();
    std::string host, port;
    if (!split_host_port(listen, host, port)) fail(fmt("некорректный адрес прослушивания «%s» (ожидается host:port)", listen.c_str()));

    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    hints.ai_flags = AI_PASSIVE;
    addrinfo* res = nullptr;
    int rc = getaddrinfo(host.empty() ? nullptr : host.c_str(), port.c_str(), &hints, &res);
    if (rc != 0 || !res) fail(fmt("не удалось разрешить адрес %s: %s", listen.c_str(), wsa_error_text(rc).c_str()));
    SOCKET ls = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (ls == INVALID_SOCKET) {
        freeaddrinfo(res);
        fail("не удалось создать слушающий сокет");
    }
    int excl = 1;
    setsockopt(ls, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char*)&excl, sizeof(excl));
    if (bind(ls, res->ai_addr, (int)res->ai_addrlen) == SOCKET_ERROR) {
        int err = WSAGetLastError();
        freeaddrinfo(res);
        closesocket(ls);
        fail(fmt("не удалось занять адрес %s: %s", listen.c_str(), wsa_error_text(err).c_str()));
    }
    freeaddrinfo(res);
    if (::listen(ls, SOMAXCONN) == SOCKET_ERROR) {
        int err = WSAGetLastError();
        closesocket(ls);
        fail(fmt("не удалось начать прослушивание %s: %s", listen.c_str(), wsa_error_text(err).c_str()));
    }
    sockaddr_in bound{};
    int blen = sizeof(bound);
    getsockname(ls, (sockaddr*)&bound, &blen);
    uint16_t actual_port = ntohs(bound.sin_port);
    std::string display_host = host.empty() ? "0.0.0.0" : host;

    auto shared = std::make_shared<RelayShared>();
    std::thread([ls, shared] {
        for (;;) {
            SOCKET c = accept(ls, nullptr, nullptr);
            if (c == INVALID_SOCKET) {
                int err = WSAGetLastError();
                if (err == WSAEINTR) continue;
                Sleep(50); // например, нехватка дескрипторов — не крутимся вхолостую
                continue;
            }
            uint64_t id;
            {
                std::lock_guard<std::mutex> lk(shared->m);
                id = shared->next_conn_id++;
                if (shared->next_conn_id == 0) shared->next_conn_id = 1;
            }
            try {
                std::thread(relay_handle_conn, c, shared, id).detach();
            } catch (const std::exception&) {
                closesocket(c);
            }
        }
    }).detach();

    return Relay{fmt("%s:%u", display_host.c_str(), (unsigned)actual_port)};
}

// ===========================================================================
// Клиентская сессия: подключение, вход в комнату, рукопожатие, транспорт
// ===========================================================================

struct ConnectError : Error {
    using Error::Error;
};

inline SOCKET connect_tcp_endpoint(const std::string& addr, DWORD timeout_ms, const char* what) {
    ensure_winsock();
    std::string host, port;
    if (!split_host_port(addr, host, port) || host.empty()) {
        throw ConnectError(fmt("некорректный адрес %s «%s» (ожидается host:port)", what, addr.c_str()));
    }
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    addrinfo* res = nullptr;
    int rc = getaddrinfo(host.c_str(), port.c_str(), &hints, &res);
    if (rc != 0 || !res) {
        throw ConnectError(fmt("не удалось разрешить адрес %s %s: %s", what, addr.c_str(), wsa_error_text(rc).c_str()));
    }
    SOCKET result = INVALID_SOCKET;
    int last_err = 0;
    for (addrinfo* ai = res; ai; ai = ai->ai_next) {
        SOCKET s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s == INVALID_SOCKET) {
            last_err = WSAGetLastError();
            continue;
        }
        u_long nonblocking = 1;
        ioctlsocket(s, FIONBIO, &nonblocking);
        int cr = connect(s, ai->ai_addr, (int)ai->ai_addrlen);
        bool ok = false;
        if (cr == 0) {
            ok = true;
        } else {
            int err = WSAGetLastError();
            if (err == WSAEWOULDBLOCK || err == WSAEINPROGRESS) {
                fd_set wfds, efds;
                FD_ZERO(&wfds);
                FD_ZERO(&efds);
                FD_SET(s, &wfds);
                FD_SET(s, &efds);
                timeval tv;
                tv.tv_sec = (long)(timeout_ms / 1000);
                tv.tv_usec = (long)((timeout_ms % 1000) * 1000);
                int sr = select(0, nullptr, &wfds, &efds, &tv);
                if (sr > 0 && (FD_ISSET(s, &wfds) || FD_ISSET(s, &efds))) {
                    int soerr = 0;
                    int slen = sizeof(soerr);
                    getsockopt(s, SOL_SOCKET, SO_ERROR, (char*)&soerr, &slen);
                    // На Windows неудачный connect приходит в exceptfds; SO_ERROR
                    // содержит настоящую причину (а не 0 из WSAGetLastError).
                    if (soerr == 0 && FD_ISSET(s, &wfds) && !FD_ISSET(s, &efds)) {
                        ok = true;
                    } else {
                        last_err = soerr != 0 ? soerr : WSAECONNREFUSED;
                    }
                } else if (sr == 0) {
                    last_err = WSAETIMEDOUT;
                } else {
                    last_err = WSAGetLastError();
                    if (last_err == 0) last_err = WSAECONNREFUSED;
                }
            } else {
                last_err = err;
            }
        }
        nonblocking = 0;
        ioctlsocket(s, FIONBIO, &nonblocking);
        if (ok) {
            result = s;
            break;
        }
        closesocket(s);
    }
    freeaddrinfo(res);
    if (result == INVALID_SOCKET) {
        if (last_err == WSAETIMEDOUT) throw ConnectError(fmt("не удалось подключиться к %s %s: таймаут", what, addr.c_str()));
        throw ConnectError(fmt("не удалось подключиться к %s %s: %s", what, addr.c_str(), wsa_error_text(last_err).c_str()));
    }
    int one = 1;
    setsockopt(result, IPPROTO_TCP, TCP_NODELAY, (const char*)&one, sizeof(one));
    return result;
}

// Рукопожатие SOCKS5 (RFC 1928, метод 0x00 «без аутентификации», команда CONNECT).
// После него сокет прозрачно передаёт поток до целевого релея; для Tor это
// скрывает от локальной сети/провайдера IP релея и факт подключения именно к нему.
inline void socks5_handshake(SOCKET s, const std::string& host, const std::string& port, DWORD timeout_ms) {
    DWORD tv = timeout_ms ? timeout_ms : 10000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char*)&tv, sizeof(tv));
    struct TimeoutReset {
        SOCKET s;
        ~TimeoutReset() {
            DWORD zero = 0;
            setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&zero, sizeof(zero));
            setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char*)&zero, sizeof(zero));
        }
    } reset{s};
    try {
        const u8 greet[3] = {0x05, 0x01, 0x00};
        send_all(s, greet, sizeof(greet), "ошибка отправки в SOCKS5-прокси");
        u8 method[2]{};
        bool eof = false;
        if (!recv_exact(s, method, 2, "ошибка чтения от SOCKS5-прокси", eof) || method[0] != 0x05) {
            throw ConnectError("SOCKS5-прокси закрыл соединение или прислал некорректный ответ");
        }
        if (method[1] != 0x00) {
            throw ConnectError("SOCKS5-прокси требует аутентификацию (поддерживается только метод без пароля)");
        }
        Bytes req{0x05, 0x01, 0x00};
        u8 addr4[4]{}, addr6[16]{};
        if (inet_pton(AF_INET, host.c_str(), addr4) == 1) {
            req.push_back(0x01);
            req.insert(req.end(), addr4, addr4 + 4);
        } else if (inet_pton(AF_INET6, host.c_str(), addr6) == 1) {
            req.push_back(0x04);
            req.insert(req.end(), addr6, addr6 + 16);
        } else {
            if (host.empty() || host.size() > 255) throw ConnectError("недопустимое имя релея для SOCKS5");
            req.push_back(0x03);
            req.push_back((u8)host.size());
            req.insert(req.end(), host.begin(), host.end());
        }
        int p = std::atoi(port.c_str());
        if (p <= 0 || p > 65535) throw ConnectError("некорректный порт релея для SOCKS5");
        req.push_back((u8)(p >> 8));
        req.push_back((u8)(p & 0xff));
        send_all(s, req.data(), req.size(), "ошибка отправки запроса SOCKS5");
        wipe_bytes(req);
        u8 hdr[4]{};
        if (!recv_exact(s, hdr, 4, "ошибка чтения ответа SOCKS5", eof) || hdr[0] != 0x05) {
            throw ConnectError("SOCKS5-прокси закрыл соединение или прислал некорректный ответ");
        }
        if (hdr[1] != 0x00) {
            throw ConnectError(fmt("SOCKS5-прокси отклонил подключение к %s:%s (код %u)", host.c_str(), port.c_str(),
                                   (unsigned)hdr[1]));
        }
        size_t skip = 0;
        if (hdr[3] == 0x01) skip = 4;
        else if (hdr[3] == 0x04) skip = 16;
        else if (hdr[3] == 0x03) {
            u8 len = 0;
            if (!recv_exact(s, &len, 1, "ошибка чтения ответа SOCKS5", eof)) throw ConnectError("SOCKS5-прокси закрыл соединение");
            skip = len;
        } else {
            throw ConnectError("SOCKS5-прокси прислал некорректный адрес в ответе");
        }
        u8 scratch[255 + 2];
        if (!recv_exact(s, scratch, skip + 2, "ошибка чтения ответа SOCKS5", eof)) {
            throw ConnectError("SOCKS5-прокси закрыл соединение");
        }
    } catch (const ConnectError&) {
        throw;
    } catch (const std::exception& e) {
        throw ConnectError(e.what());
    }
}

inline SOCKET connect_tcp(const std::string& addr, DWORD timeout_ms, const std::string& socks5_proxy = {}) {
    if (socks5_proxy.empty()) return connect_tcp_endpoint(addr, timeout_ms, "релею");
    std::string host, port;
    if (!split_host_port(addr, host, port) || host.empty()) {
        throw ConnectError(fmt("некорректный адрес релея «%s» (ожидается host:port)", addr.c_str()));
    }
    SOCKET s = connect_tcp_endpoint(socks5_proxy, timeout_ms, "SOCKS5-прокси");
    try {
        socks5_handshake(s, host, port, timeout_ms);
    } catch (...) {
        closesocket(s);
        throw;
    }
    return s;
}

// Абстракция канала кадров: одинаково для TCP-релея и прямого UDP P2P.
// write() отправляет один кадр (u32 BE длина || payload), read() возвращает
// следующий кадр (nullopt — чистое закрытие) либо бросает Error/TimeoutError.
struct FrameConn {
    virtual ~FrameConn() = default;
    virtual void read_timeout(DWORD ms) = 0;
    virtual void write_timeout(DWORD ms) = 0;
    virtual void write(const Bytes& frame) = 0;
    virtual void write(const u8* p, size_t n) { write(Bytes(p, p + n)); }
    virtual std::optional<Bytes> read() = 0;
    virtual void close() = 0;
};

struct RelayConn : FrameConn {
    SOCKET s = INVALID_SOCKET;

    explicit RelayConn(SOCKET sock = INVALID_SOCKET) : s(sock) {}
    RelayConn(const RelayConn&) = delete;
    RelayConn& operator=(const RelayConn&) = delete;
    RelayConn(RelayConn&& o) noexcept : s(o.s) { o.s = INVALID_SOCKET; }
    RelayConn& operator=(RelayConn&& o) noexcept {
        if (this != &o) {
            close();
            s = o.s;
            o.s = INVALID_SOCKET;
        }
        return *this;
    }
    ~RelayConn() override { close(); }

    void close() override {
        if (s != INVALID_SOCKET) {
            shutdown(s, SD_BOTH);
            closesocket(s);
            s = INVALID_SOCKET;
        }
    }
    void read_timeout(DWORD ms) override { setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char*)&ms, sizeof(ms)); }
    void write_timeout(DWORD ms) override { setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char*)&ms, sizeof(ms)); }
    void write(const u8* p, size_t n) override { write_frame(s, p, n); }
    void write(const Bytes& f) override { write_frame(s, f); }
    std::optional<Bytes> read() override { return read_frame(s, "ошибка обмена с релеем"); }
};

// ===========================================================================
// Прямой P2P-канал: UDP hole punching + STUN + надёжный поток поверх UDP
// ===========================================================================
//
// Сигналинг без сервера: хост печатает код-приглашение hp1.<base64url>
// (кандидаты хоста, room_id, PSK), гость возвращает код-ответ hp2.<base64url>
// (свои кандидаты, room_id). Коды передаются любым мессенджером.
// STUN (публичные серверы) лишь сообщает внешний адрес:port UDP-сокета.
// Далее обе стороны шлют PROBE на все кандидаты друг друга; после первого
// ответа канал считается пробитым, поверх него идёт надёжный поток сегментов
// (DATA/ACK с повторами) с теми же кадрами и шифрованием, что и через релей.
//
// Пакет UDP: "HCP1" (4) || тип (1) || room_id (16) || тело.
//   PROBE(1)/PROBE_ACK(2): cookie(8) — пробивка NAT и keepalive.
//   DATA(3): seq u32 BE || фрагмент потока (<= P2P_MAX_SEG).
//   ACK(4): ack_next u32 BE (кумулятивный: все seq < ack_next получены).
//   BYE(5): final_seq u32 BE — сколько всего сегментов отправлено (для чистого EOF).

constexpr size_t P2P_MAX_SEG = 1100;
constexpr size_t P2P_WINDOW = 64;
constexpr DWORD P2P_RTO_MS = 300;
constexpr DWORD P2P_KEEPALIVE_MS = 5000;
constexpr DWORD P2P_DEAD_MS = 30000;
constexpr DWORD P2P_PUNCH_TIMEOUT_MS = 60000;
constexpr size_t P2P_MAX_CANDIDATES = 16;
constexpr u8 P2P_PROBE = 1, P2P_PROBE_ACK = 2, P2P_DATA = 3, P2P_ACK = 4, P2P_BYE = 5;
constexpr u8 P2P_MAGIC[4] = {'H', 'C', 'P', '1'};
constexpr size_t P2P_HDR_LEN = 4 + 1 + ROOM_ID_LEN;

struct P2PCandidate {
    Arr<4> ip{}; // байты в сетевом порядке (как в sin_addr)
    uint16_t port = 0;
};
inline bool operator==(const P2PCandidate& a, const P2PCandidate& b) { return a.ip == b.ip && a.port == b.port; }

inline P2PCandidate p2p_cand_from_sockaddr(const sockaddr_in& a) {
    P2PCandidate c;
    std::memcpy(c.ip.data(), &a.sin_addr, 4);
    c.port = ntohs(a.sin_port);
    return c;
}
inline sockaddr_in p2p_sockaddr_from_cand(const P2PCandidate& c) {
    sockaddr_in a{};
    a.sin_family = AF_INET;
    std::memcpy(&a.sin_addr, c.ip.data(), 4);
    a.sin_port = htons(c.port);
    return a;
}
inline std::string p2p_candidate_text(const P2PCandidate& c) {
    char buf[INET_ADDRSTRLEN] = {0};
    inet_ntop(AF_INET, c.ip.data(), buf, sizeof(buf));
    return fmt("%s:%u", buf, (unsigned)c.port);
}

// --- STUN (RFC 5389, только IPv4 Binding) -----------------------------------

inline std::vector<std::string> default_stun_servers() {
    return {"stun.cloudflare.com:3478", "stun.l.google.com:19302", "stun1.l.google.com:19302"};
}

inline std::optional<P2PCandidate> stun_parse_response(const u8* pkt, size_t len, const Arr<12>& tid) {
    if (len < 20) return std::nullopt;
    if (pkt[0] != 0x01 || pkt[1] != 0x01) return std::nullopt; // Binding Success Response
    const uint32_t cookie = ((uint32_t)pkt[4] << 24) | ((uint32_t)pkt[5] << 16) | ((uint32_t)pkt[6] << 8) | pkt[7];
    if (cookie != 0x2112A442u) return std::nullopt;
    if (std::memcmp(pkt + 8, tid.data(), 12) != 0) return std::nullopt;
    const size_t mlen = ((size_t)pkt[2] << 8) | pkt[3];
    if (20 + mlen > len) return std::nullopt;
    const u8* q = pkt + 20;
    const u8* end = q + mlen;
    std::optional<P2PCandidate> mapped, xor_mapped;
    while (q + 4 <= end) {
        const uint16_t type = (uint16_t)((q[0] << 8) | q[1]);
        const uint16_t alen = (uint16_t)((q[2] << 8) | q[3]);
        q += 4;
        if (q + alen > end) break;
        if ((type == 0x0020 || type == 0x0001) && alen >= 8 && q[1] == 0x01) {
            static const u8 cookie_be[4] = {0x21, 0x12, 0xA4, 0x42};
            P2PCandidate c;
            c.port = (uint16_t)((q[2] << 8) | q[3]);
            if (type == 0x0020) {
                c.port ^= 0x2112;
                for (int i = 0; i < 4; ++i) c.ip[(size_t)i] = (u8)(q[4 + i] ^ cookie_be[i]);
            } else {
                for (int i = 0; i < 4; ++i) c.ip[(size_t)i] = q[4 + i];
            }
            if (c.port != 0) {
                if (type == 0x0020) xor_mapped = c;
                else mapped = c;
            }
        }
        q += alen;
    }
    return xor_mapped ? xor_mapped : mapped;
}

inline std::optional<P2PCandidate> stun_query(SOCKET s, const std::string& server, DWORD timeout_ms = 900) {
    std::string host, port;
    if (!split_host_port(server, host, port) || host.empty() || port.empty()) return std::nullopt;
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_protocol = IPPROTO_UDP;
    addrinfo* res = nullptr;
    if (getaddrinfo(host.c_str(), port.c_str(), &hints, &res) != 0 || !res) {
        if (res) freeaddrinfo(res);
        return std::nullopt;
    }
    sockaddr_in dst{};
    std::memcpy(&dst, res->ai_addr, sizeof(dst));
    freeaddrinfo(res);
    Arr<12> tid{};
    fill_random(tid.data(), tid.size());
    u8 req[20]{};
    req[0] = 0x00;
    req[1] = 0x01;
    req[2] = 0x00;
    req[3] = 0x00;
    req[4] = 0x21;
    req[5] = 0x12;
    req[6] = 0xA4;
    req[7] = 0x42;
    std::memcpy(req + 8, tid.data(), 12);
    if (sendto(s, (const char*)req, sizeof(req), 0, (const sockaddr*)&dst, sizeof(dst)) == SOCKET_ERROR) {
        return std::nullopt;
    }
    const ULONGLONG deadline = GetTickCount64() + timeout_ms;
    for (;;) {
        const ULONGLONG now = GetTickCount64();
        if (now >= deadline) return std::nullopt;
        const DWORD rem = (DWORD)(deadline - now);
        fd_set rd;
        FD_ZERO(&rd);
        FD_SET(s, &rd);
        timeval tv{};
        tv.tv_sec = rem / 1000;
        tv.tv_usec = (rem % 1000) * 1000;
        const int sr = select(0, &rd, nullptr, nullptr, &tv);
        if (sr <= 0) {
            if (sr == 0) return std::nullopt;
            return std::nullopt;
        }
        u8 buf[512];
        sockaddr_in from{};
        int flen = sizeof(from);
        const int n = recvfrom(s, (char*)buf, sizeof(buf), 0, (sockaddr*)&from, &flen);
        if (n <= 0) {
            const int err = WSAGetLastError();
            if (err == WSAECONNRESET || err == WSAEMSGSIZE) continue;
            continue;
        }
        if (auto c = stun_parse_response(buf, (size_t)n, tid)) return c;
    }
}

// --- Сбор кандидатов и коды приглашения/ответа ------------------------------

struct P2PCandidateSet {
    std::vector<P2PCandidate> list;
    bool public_found = false;
};

inline P2PCandidateSet gather_p2p_candidates(SOCKET s, uint16_t local_port, const std::vector<std::string>& stun_servers) {
    P2PCandidateSet out;
    auto add = [&](const P2PCandidate& c) {
        if (c.port == 0) return;
        for (const auto& e : out.list)
            if (e == c) return;
        if (out.list.size() < P2P_MAX_CANDIDATES) out.list.push_back(c);
    };
    P2PCandidate lo;
    lo.ip = {127, 0, 0, 1};
    lo.port = local_port;
    add(lo);
    char host[256];
    if (gethostname(host, sizeof(host)) == 0) {
        addrinfo hints{};
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM; // как в lan_ipv4(): тип сокета не влияет на список адресов
        addrinfo* res = nullptr;
        if (getaddrinfo(host, nullptr, &hints, &res) == 0) {
            for (addrinfo* ai = res; ai; ai = ai->ai_next) {
                if (ai->ai_family != AF_INET) continue;
                const sockaddr_in* sin = (const sockaddr_in*)ai->ai_addr;
                if (sin->sin_addr.s_addr == 0) continue;
                P2PCandidate c = p2p_cand_from_sockaddr(*sin);
                c.port = local_port; // в ответе getaddrinfo с nullptr-сервисом порт нулевой
                add(c);
            }
            freeaddrinfo(res);
        }
    }
    for (const std::string& srv : stun_servers) {
        if (auto pub = stun_query(s, srv)) {
            add(*pub);
            out.public_found = true;
            break;
        }
    }
    return out;
}

inline std::string p2p_code_grouped(const char* prefix, const Bytes& payload) {
    std::string enc = base64url_encode(payload.data(), payload.size());
    std::string out = prefix;
    for (size_t i = 0; i < enc.size(); i += 8) {
        if (i > 0) out.push_back('.');
        out.append(enc, i, std::min<size_t>(8, enc.size() - i));
    }
    wipe_string(enc);
    return out;
}

inline std::string encode_p2p_invite(const std::vector<P2PCandidate>& cands, const Arr<ROOM_ID_LEN>& room_id,
                                     const Arr<PSK_LEN>& psk) {
    if (cands.empty() || cands.size() > P2P_MAX_CANDIDATES) throw CodeError("недопустимое число адресов для приглашения");
    Bytes payload;
    payload.reserve(2 + cands.size() * 6 + ROOM_ID_LEN + PSK_LEN);
    payload.push_back(CODE_VERSION);
    payload.push_back((u8)cands.size());
    for (const auto& c : cands) {
        payload.insert(payload.end(), c.ip.begin(), c.ip.end());
        payload.push_back((u8)(c.port >> 8));
        payload.push_back((u8)c.port);
    }
    payload.insert(payload.end(), room_id.begin(), room_id.end());
    payload.insert(payload.end(), psk.begin(), psk.end());
    std::string out = p2p_code_grouped("hp1.", payload);
    crypto_wipe(payload.data(), payload.size());
    return out;
}

inline std::string encode_p2p_reply(const std::vector<P2PCandidate>& cands, const Arr<ROOM_ID_LEN>& room_id) {
    if (cands.empty() || cands.size() > P2P_MAX_CANDIDATES) throw CodeError("недопустимое число адресов для ответа");
    Bytes payload;
    payload.reserve(2 + cands.size() * 6 + ROOM_ID_LEN);
    payload.push_back(CODE_VERSION);
    payload.push_back((u8)cands.size());
    for (const auto& c : cands) {
        payload.insert(payload.end(), c.ip.begin(), c.ip.end());
        payload.push_back((u8)(c.port >> 8));
        payload.push_back((u8)c.port);
    }
    payload.insert(payload.end(), room_id.begin(), room_id.end());
    return p2p_code_grouped("hp2.", payload);
}

inline void decode_p2p_code(std::string_view input, const char* prefix, bool with_psk,
                            std::vector<P2PCandidate>& cands, Arr<ROOM_ID_LEN>& room_id, Arr<PSK_LEN>* psk) {
    std::string cleaned;
    struct WipeString {
        std::string& s;
        ~WipeString() { wipe_string(s); }
    } cleaned_guard{cleaned};
    for (char c : input) {
        const unsigned char u = (unsigned char)c;
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f') continue;
        cleaned.push_back(c);
    }
    if (cleaned.empty()) throw CodeError("код пустой");
    const std::string pfx(prefix);
    if (cleaned.rfind(pfx, 0) != 0) throw CodeError("код должен начинаться с «" + pfx + "»");
    std::string rest;
    WipeString rest_guard{rest};
    for (size_t i = pfx.size(); i < cleaned.size(); ++i)
        if (cleaned[i] != '.') rest.push_back(cleaned[i]);
    Bytes raw;
    if (!base64url_decode(rest, raw)) throw CodeError("код повреждён или обрезан");
    struct WipeBytes {
        Bytes& b;
        ~WipeBytes() { crypto_wipe(b.data(), b.size()); }
    } wipe_raw{raw};
    if (raw.size() < 2 || raw[0] != CODE_VERSION) throw CodeError("неподдерживаемая версия кода");
    const size_t n = raw[1];
    if (n == 0 || n > P2P_MAX_CANDIDATES) throw CodeError("код повреждён или обрезан");
    const size_t expected = 2 + n * 6 + ROOM_ID_LEN + (with_psk ? PSK_LEN : 0);
    if (raw.size() != expected) throw CodeError("код повреждён или обрезан");
    cands.clear();
    cands.reserve(n);
    size_t off = 2;
    for (size_t i = 0; i < n; ++i) {
        P2PCandidate c;
        std::memcpy(c.ip.data(), raw.data() + off, 4);
        c.port = (uint16_t)(((uint16_t)raw[off + 4] << 8) | raw[off + 5]);
        off += 6;
        if (c.port == 0) throw CodeError("в коде некорректный адрес");
        cands.push_back(c);
    }
    std::memcpy(room_id.data(), raw.data() + off, ROOM_ID_LEN);
    off += ROOM_ID_LEN;
    if (with_psk) std::memcpy(psk->data(), raw.data() + off, PSK_LEN);
}

// --- UDP-пакеты и пробивка NAT ----------------------------------------------

inline Bytes p2p_make_packet(u8 type, const Arr<ROOM_ID_LEN>& rid, const u8* body, size_t n) {
    Bytes p(P2P_HDR_LEN + n);
    std::memcpy(p.data(), P2P_MAGIC, 4);
    p[4] = type;
    std::memcpy(p.data() + 5, rid.data(), ROOM_ID_LEN);
    if (n) std::memcpy(p.data() + P2P_HDR_LEN, body, n);
    return p;
}

inline bool p2p_parse_packet(const u8* d, size_t n, u8& type, Arr<ROOM_ID_LEN>& rid, const u8*& body, size_t& blen) {
    if (n < P2P_HDR_LEN) return false;
    if (std::memcmp(d, P2P_MAGIC, 4) != 0) return false;
    type = d[4];
    std::memcpy(rid.data(), d + 5, ROOM_ID_LEN);
    body = d + P2P_HDR_LEN;
    blen = n - P2P_HDR_LEN;
    return true;
}

inline void p2p_send_raw(SOCKET s, const sockaddr_in& to, const Bytes& pkt) {
    sendto(s, (const char*)pkt.data(), (int)pkt.size(), 0, (const sockaddr*)&to, sizeof(to));
}

inline void p2p_send_probe_ack(SOCKET s, const sockaddr_in& to, const Arr<ROOM_ID_LEN>& rid, const u8* cookie, size_t n) {
    Bytes pkt = p2p_make_packet(P2P_PROBE_ACK, rid, cookie, n);
    p2p_send_raw(s, to, pkt);
}

// Шлёт PROBE на все кандидаты собеседника, пока не придёт валидный ответ
// (PROBE или PROBE_ACK с тем же room_id). Возвращает адрес, с которого ответил
// собеседник (уже с учётом NAT). nullopt — таймаут.
inline std::optional<sockaddr_in> p2p_punch(SOCKET s, const Arr<ROOM_ID_LEN>& rid,
                                            const std::vector<P2PCandidate>& peers, DWORD timeout_ms) {
    if (peers.empty()) return std::nullopt;
    Arr<8> cookie{};
    fill_random(cookie.data(), cookie.size());
    const Bytes probe = p2p_make_packet(P2P_PROBE, rid, cookie.data(), cookie.size());
    std::optional<sockaddr_in> confirmed;
    const ULONGLONG start = GetTickCount64();
    ULONGLONG last_probe = 0;
    while (GetTickCount64() - start < timeout_ms) {
        const ULONGLONG now = GetTickCount64();
        if (now - last_probe >= 200) {
            for (const auto& c : peers) p2p_send_raw(s, p2p_sockaddr_from_cand(c), probe);
            last_probe = now;
        }
        fd_set rd;
        FD_ZERO(&rd);
        FD_SET(s, &rd);
        timeval tv{0, 30000};
        const int sr = select(0, &rd, nullptr, nullptr, &tv);
        if (sr <= 0) continue;
        u8 buf[2048];
        sockaddr_in from{};
        int flen = sizeof(from);
        const int n = recvfrom(s, (char*)buf, sizeof(buf), 0, (sockaddr*)&from, &flen);
        if (n <= 0) continue;
        u8 type = 0;
        Arr<ROOM_ID_LEN> pr{};
        const u8* body = nullptr;
        size_t blen = 0;
        if (!p2p_parse_packet(buf, (size_t)n, type, pr, body, blen) || pr != rid) continue;
        if (type == P2P_PROBE && blen == 8) {
            p2p_send_probe_ack(s, from, rid, body, blen);
            confirmed = from;
            return confirmed;
        }
        if (type == P2P_PROBE_ACK && blen == 8 && std::memcmp(body, cookie.data(), 8) == 0) {
            confirmed = from;
            return confirmed;
        }
    }
    return std::nullopt;
}

// --- Надёжный поток поверх UDP ---------------------------------------------

class P2PConn : public FrameConn {
public:
    P2PConn(SOCKET s, const sockaddr_in& peer, const Arr<ROOM_ID_LEN>& rid)
        : s_(s), peer_(peer), rid_(rid), last_ack_progress_(GetTickCount64()), last_recv_(GetTickCount64()),
          last_keepalive_(GetTickCount64()) {
        fill_random(keepalive_cookie_.data(), keepalive_cookie_.size());
    }
    P2PConn(const P2PConn&) = delete;
    P2PConn& operator=(const P2PConn&) = delete;
    ~P2PConn() override {
        close();
        if (s_ != INVALID_SOCKET) {
            closesocket(s_);
            s_ = INVALID_SOCKET;
        }
    }

    void read_timeout(DWORD ms) override {
        std::lock_guard<std::mutex> lk(m_);
        read_timeout_ms_ = ms;
    }
    void write_timeout(DWORD ms) override {
        std::lock_guard<std::mutex> lk(m_);
        write_timeout_ms_ = ms;
    }

    void write(const Bytes& frame) override {
        if (frame.empty() || frame.size() > MAX_FRAME_LEN) throw Error("недопустимый размер кадра");
        std::lock_guard<std::mutex> lk(m_);
        if (!fatal_.empty()) throw Error(fatal_);
        if (closed_) throw Error("соединение закрыто");
        const size_t len = frame.size();
        const size_t off = pending_.size();
        pending_.resize(off + 4 + len);
        pending_[off] = (u8)(len >> 24);
        pending_[off + 1] = (u8)(len >> 16);
        pending_[off + 2] = (u8)(len >> 8);
        pending_[off + 3] = (u8)len;
        std::memcpy(pending_.data() + off + 4, frame.data(), len);
        pump_locked(GetTickCount64());
    }

    std::optional<Bytes> read() override {
        std::unique_lock<std::mutex> lk(m_);
        const ULONGLONG deadline = read_timeout_ms_ ? GetTickCount64() + read_timeout_ms_ : 0;
        for (;;) {
            Bytes out;
            if (take_frame_locked(out)) return out;
            if (!fatal_.empty()) throw Error(fatal_);
            ULONGLONG now = GetTickCount64();
            if (peer_bye_ && recv_next_ < peer_final_seq_ && now - bye_at_ > 3000) {
                peer_final_seq_ = recv_next_; // не ждём потерянные сегменты дольше 3 с
            }
            if (closed_ || (peer_bye_ && recv_next_ >= peer_final_seq_)) {
                if (!recv_bytes_.empty()) throw Error("соединение закрыто посреди кадра");
                return std::nullopt;
            }
            if (deadline && now >= deadline) throw TimeoutError("таймаут: собеседник не отвечает");
            tick_locked(now);
            if (!fatal_.empty()) continue;
            DWORD wait = 40;
            if (deadline) {
                now = GetTickCount64();
                const ULONGLONG left = deadline > now ? deadline - now : 0;
                if (left < wait) wait = (DWORD)left;
                if (wait == 0) continue;
            }
            const SOCKET s = s_;
            lk.unlock();
            fd_set rd;
            FD_ZERO(&rd);
            FD_SET(s, &rd);
            timeval tv{0, (long)wait * 1000};
            const int sr = select(0, &rd, nullptr, nullptr, &tv);
            u8 buf[2048];
            sockaddr_in from{};
            int flen = sizeof(from);
            int n = -1;
            if (sr > 0 && FD_ISSET(s, &rd)) {
                n = recvfrom(s, (char*)buf, sizeof(buf), 0, (sockaddr*)&from, &flen);
            }
            lk.lock();
            if (closed_) continue;
            if (n > 0) {
                u8 type = 0;
                Arr<ROOM_ID_LEN> pr{};
                const u8* body = nullptr;
                size_t blen = 0;
                if (p2p_parse_packet(buf, (size_t)n, type, pr, body, blen) && pr == rid_) {
                    peer_ = from;
                    process_packet_locked(type, body, blen, GetTickCount64());
                }
            }
        }
    }

    void close() override {
        std::lock_guard<std::mutex> lk(m_);
        if (!closed_) {
            closed_ = true;
            if (s_ != INVALID_SOCKET) {
                const ULONGLONG now = GetTickCount64();
                pump_locked(now);
                const uint32_t final_seq = next_seq_;
                const u8 body[4] = {(u8)(final_seq >> 24), (u8)(final_seq >> 16), (u8)(final_seq >> 8), (u8)final_seq};
                const Bytes bye = p2p_make_packet(P2P_BYE, rid_, body, 4);
                // Несколько повторов неподтверждённых сегментов и BYE, чтобы короткий
                // хвост успел дойти без TCP-подобного FIN.
                for (int round = 0; round < 3; ++round) {
                    for (const Seg& seg : unacked_) send_seg_locked(seg);
                    p2p_send_raw(s_, peer_, bye);
                    if (round != 2) Sleep(30);
                }
            }
        }
        wipe_buffers_locked();
        cv_.notify_all();
    }

private:
    struct Seg {
        uint32_t seq = 0;
        Bytes data;
        ULONGLONG last_send = 0;
    };

    SOCKET s_;
    sockaddr_in peer_;
    Arr<ROOM_ID_LEN> rid_;
    mutable std::mutex m_;
    std::condition_variable cv_;
    bool closed_ = false;
    std::string fatal_;
    DWORD read_timeout_ms_ = 0;
    DWORD write_timeout_ms_ = 0;

    // Отправка
    Bytes pending_;
    std::deque<Seg> unacked_;
    uint32_t next_seq_ = 0;
    ULONGLONG last_ack_progress_ = 0;

    // Приём
    uint32_t recv_next_ = 0;
    std::map<uint32_t, Bytes> recv_ooo_;
    Bytes recv_bytes_;
    bool peer_bye_ = false;
    uint32_t peer_final_seq_ = 0;
    ULONGLONG bye_at_ = 0;
    ULONGLONG last_recv_ = 0;
    ULONGLONG last_keepalive_ = 0;
    Arr<8> keepalive_cookie_{};

    void wipe_buffers_locked() {
        wipe_bytes(pending_);
        for (auto& seg : unacked_) wipe_bytes(seg.data);
        unacked_.clear();
        for (auto& kv : recv_ooo_) wipe_bytes(kv.second);
        recv_ooo_.clear();
        wipe_bytes(recv_bytes_);
        crypto_wipe(keepalive_cookie_.data(), keepalive_cookie_.size());
    }

    void send_seg_locked(const Seg& seg) {
        Bytes pkt = p2p_make_packet(P2P_DATA, rid_, nullptr, 0);
        pkt.reserve(P2P_HDR_LEN + 4 + seg.data.size());
        pkt.push_back((u8)(seg.seq >> 24));
        pkt.push_back((u8)(seg.seq >> 16));
        pkt.push_back((u8)(seg.seq >> 8));
        pkt.push_back((u8)seg.seq);
        pkt.insert(pkt.end(), seg.data.begin(), seg.data.end());
        p2p_send_raw(s_, peer_, pkt);
    }

    void send_ack_locked() {
        const uint32_t a = recv_next_;
        const u8 body[4] = {(u8)(a >> 24), (u8)(a >> 16), (u8)(a >> 8), (u8)a};
        const Bytes pkt = p2p_make_packet(P2P_ACK, rid_, body, 4);
        p2p_send_raw(s_, peer_, pkt);
    }

    void pump_locked(ULONGLONG now) {
        if (unacked_.empty() && !pending_.empty()) last_ack_progress_ = now;
        while (unacked_.size() < P2P_WINDOW && !pending_.empty()) {
            const size_t n = std::min<size_t>(P2P_MAX_SEG, pending_.size());
            Seg seg;
            seg.seq = next_seq_++;
            seg.data.assign(pending_.begin(), pending_.begin() + (ptrdiff_t)n);
            crypto_wipe(pending_.data(), n);
            pending_.erase(pending_.begin(), pending_.begin() + (ptrdiff_t)n);
            seg.last_send = now;
            send_seg_locked(seg);
            unacked_.push_back(std::move(seg));
        }
    }

    void tick_locked(ULONGLONG now) {
        if (!fatal_.empty()) return;
        if (now - last_recv_ > P2P_DEAD_MS) {
            fatal_ = "собеседник не отвечает (соединение потеряно)";
            cv_.notify_all();
            return;
        }
        if (!unacked_.empty() && now - last_ack_progress_ > P2P_DEAD_MS) {
            fatal_ = "собеседник не отвечает (данные не доставлены)";
            cv_.notify_all();
            return;
        }
        for (Seg& seg : unacked_) {
            if (now - seg.last_send >= P2P_RTO_MS) {
                send_seg_locked(seg);
                seg.last_send = now;
            }
        }
        if (now - last_keepalive_ >= P2P_KEEPALIVE_MS) {
            fill_random(keepalive_cookie_.data(), keepalive_cookie_.size());
            const Bytes probe = p2p_make_packet(P2P_PROBE, rid_, keepalive_cookie_.data(), keepalive_cookie_.size());
            p2p_send_raw(s_, peer_, probe);
            last_keepalive_ = now;
        }
    }

    void process_packet_locked(u8 type, const u8* body, size_t blen, ULONGLONG now) {
        last_recv_ = now;
        if (type == P2P_PROBE && blen == 8) {
            p2p_send_probe_ack(s_, peer_, rid_, body, blen);
            return;
        }
        if (type == P2P_PROBE_ACK) return;
        if (type == P2P_ACK && blen == 4) {
            const uint32_t ack = ((uint32_t)body[0] << 24) | ((uint32_t)body[1] << 16) | ((uint32_t)body[2] << 8) | body[3];
            if (ack > next_seq_) return;
            bool progress = false;
            while (!unacked_.empty() && unacked_.front().seq < ack) {
                wipe_bytes(unacked_.front().data);
                unacked_.pop_front();
                progress = true;
            }
            if (progress) {
                last_ack_progress_ = now;
                pump_locked(now);
            }
            return;
        }
        if (type == P2P_DATA && blen >= 4) {
            const size_t plen = blen - 4;
            if (plen == 0 || plen > P2P_MAX_SEG) return;
            const uint32_t seq = ((uint32_t)body[0] << 24) | ((uint32_t)body[1] << 16) | ((uint32_t)body[2] << 8) | body[3];
            if (seq == recv_next_) {
                recv_bytes_.insert(recv_bytes_.end(), body + 4, body + blen);
                ++recv_next_;
                for (;;) {
                    auto it = recv_ooo_.find(recv_next_);
                    if (it == recv_ooo_.end()) break;
                    recv_bytes_.insert(recv_bytes_.end(), it->second.begin(), it->second.end());
                    wipe_bytes(it->second);
                    recv_ooo_.erase(it);
                    ++recv_next_;
                }
            } else if (seq > recv_next_ && seq < recv_next_ + 2 * (uint32_t)P2P_WINDOW) {
                if (recv_ooo_.find(seq) == recv_ooo_.end()) recv_ooo_.emplace(seq, Bytes(body + 4, body + blen));
            }
            send_ack_locked();
            cv_.notify_all();
            return;
        }
        if (type == P2P_BYE && blen >= 4) {
            const uint32_t fin = ((uint32_t)body[0] << 24) | ((uint32_t)body[1] << 16) | ((uint32_t)body[2] << 8) | body[3];
            if (!peer_bye_) {
                peer_bye_ = true;
                peer_final_seq_ = fin;
                bye_at_ = now;
            }
            send_ack_locked();
            cv_.notify_all();
            return;
        }
    }

    bool take_frame_locked(Bytes& out) {
        if (recv_bytes_.size() < 4) return false;
        const size_t len = ((size_t)recv_bytes_[0] << 24) | ((size_t)recv_bytes_[1] << 16) |
                           ((size_t)recv_bytes_[2] << 8) | recv_bytes_[3];
        if (len == 0 || len > MAX_FRAME_LEN) {
            fatal_ = "кадр недопустимой длины";
            return false;
        }
        if (recv_bytes_.size() < 4 + len) return false;
        out.assign(recv_bytes_.begin() + 4, recv_bytes_.begin() + 4 + (ptrdiff_t)len);
        crypto_wipe(recv_bytes_.data(), 4 + len);
        recv_bytes_.erase(recv_bytes_.begin(), recv_bytes_.begin() + 4 + (ptrdiff_t)len);
        return true;
    }
};

inline SOCKET open_udp_v4(uint16_t& bound_port) {
    ensure_winsock();
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) fail("не удалось создать UDP-сокет");
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    a.sin_port = 0;
    if (bind(s, (sockaddr*)&a, sizeof(a)) == SOCKET_ERROR) {
        const int err = WSAGetLastError();
        closesocket(s);
        fail(fmt("не удалось занять UDP-порт: %s", wsa_error_text(err).c_str()));
    }
    int alen = sizeof(a);
    sockaddr_in got{};
    if (getsockname(s, (sockaddr*)&a, &alen) != 0) {
        closesocket(s);
        fail("не удалось определить локальный UDP-порт");
    }
    got = a;
    bound_port = ntohs(got.sin_port);
    return s;
}

inline std::string role_name(Role r) { return r == Role::Host ? "Host" : "Guest"; }

inline std::string join_rejection_text(const std::string& reason) {
    if (reason == "room_full") return "комната уже занята: в ней уже два участника";
    if (reason == "bad_request") return "релей отклонил запрос на вход";
    return "релей отклонил вход: " + reason;
}

inline Bytes join_frame(const Arr<ROOM_ID_LEN>& room_id) {
    Bytes f{CTRL_JOIN};
    f.insert(f.end(), room_id.begin(), room_id.end());
    return f;
}

struct Joined {
    RelayConn conn;
    Role role;
};

// Подключается к релею, входит в комнату room_id и получает роль (Host/Guest).
// Бросает ConnectError, если сам релей недоступен, и Error при отказе релея.
inline Joined join_room(const std::string& relay_addr, const Arr<ROOM_ID_LEN>& room_id,
                        const std::string& socks5_proxy = {}) {
    RelayConn conn(connect_tcp(relay_addr, 10000, socks5_proxy));
    conn.read_timeout(20000);
    conn.write_timeout(20000);
    conn.write(join_frame(room_id));
    auto frame = conn.read();
    if (!frame) fail("релей закрыл соединение до подтверждения входа в комнату");
    if (frame->empty()) fail("релей прислал пустой ответ");
    const u8 kind = (*frame)[0];
    if (kind == CTRL_ERROR) {
        fail(join_rejection_text(std::string(frame->begin() + 1, frame->end())));
    }
    if (kind != CTRL_OK || frame->size() != 2 || ((*frame)[1] != 0 && (*frame)[1] != 1)) {
        fail("неожиданный ответ релея на вход в комнату");
    }
    return Joined{std::move(conn), (*frame)[1] == 0 ? Role::Host : Role::Guest};
}

// Ждёт, пока в комнату войдёт второй участник. Таймаута нет.
inline void wait_for_peer(RelayConn& conn) {
    conn.read_timeout(0);
    for (;;) {
        auto frame = conn.read();
        if (!frame) fail("релей закрыл соединение в ожидании собеседника");
        if (frame->empty()) continue;
        const u8 kind = (*frame)[0];
        if (kind == CTRL_PEER_JOINED) return;
        if (kind == CTRL_PEER_LEFT) fail("собеседник зашёл и сразу вышел");
        if (kind == CTRL_ERROR) fail("релей сообщил об ошибке: " + std::string(frame->begin() + 1, frame->end()));
    }
}

// Симметричное рукопожатие после PEER_JOINED / установления P2P-канала: HELLO -> CONFIRM -> проверка.
inline TransportKeys handshake(FrameConn& conn, Role role, const Arr<PSK_LEN>& psk) {
    conn.read_timeout(15000);
    conn.write_timeout(15000);
    Handshake hs(role, psk);
    Bytes hello_frame{REC_HELLO};
    hello_frame.insert(hello_frame.end(), hs.hello().begin(), hs.hello().end());
    conn.write(hello_frame);

    auto peer_hello = conn.read();
    if (!peer_hello) fail("собеседник отключился во время рукопожатия");
    if (peer_hello->size() != 1 + HELLO_LEN || (*peer_hello)[0] != REC_HELLO) throw CryptoError(CryptoErrorKind::Protocol);
    Bytes confirm = hs.on_peer_hello(peer_hello->data() + 1, peer_hello->size() - 1);
    conn.write(confirm);

    auto peer_confirm = conn.read();
    if (!peer_confirm) fail("собеседник отключился во время рукопожатия");
    hs.on_peer_confirm(peer_confirm->data(), peer_confirm->size());

    auto keys = hs.take_keys();
    if (!keys) fail("рукопожатие не завершено");
    conn.read_timeout(0);
    conn.write_timeout(0);
    return std::move(*keys);
}

struct Incoming {
    enum class Kind { Nick, Text, PeerLeft };
    Kind kind;
    std::string value;
};

struct SessionSender {
    FrameConn& conn;
    CipherState cipher;
    Arr<HASH_LEN> aad{};

    SessionSender(FrameConn& c, CipherState&& ciph, const Arr<HASH_LEN>& a)
        : conn(c), cipher(std::move(ciph)), aad(a) {}
    SessionSender(const SessionSender&) = delete;
    SessionSender& operator=(const SessionSender&) = delete;
    ~SessionSender() { crypto_wipe(aad.data(), aad.size()); }

    void send_kind(u8 kind, const std::string& data) {
        Bytes frame = seal_with(cipher, aad, kind, (const u8*)data.data(), data.size());
        conn.write(frame);
    }
    void send_nick(const std::string& nick) { send_kind(KIND_NICK, nick); }
    void send_text(const std::string& text) { send_kind(KIND_TEXT, text); }
};

struct SessionReceiver {
    FrameConn& conn;
    CipherState cipher;
    Arr<HASH_LEN> aad{};
    std::string peer_nick = "собеседник";
    bool have_nick = false;

    SessionReceiver(FrameConn& c, CipherState&& ciph, const Arr<HASH_LEN>& a)
        : conn(c), cipher(std::move(ciph)), aad(a) {}
    SessionReceiver(const SessionReceiver&) = delete;
    SessionReceiver& operator=(const SessionReceiver&) = delete;
    ~SessionReceiver() {
        crypto_wipe(aad.data(), aad.size());
        wipe_string(peer_nick);
    }

    // Блокирующее чтение до следующего события. PeerLeft — собеседник ушёл или
    // релей закрыл комнату. Ошибки расшифровки/протокола бросают исключение.
    Incoming recv() {
        for (;;) {
            auto frame = conn.read();
            if (!frame) return {Incoming::Kind::PeerLeft, {}};
            if (frame->empty()) throw CryptoError(CryptoErrorKind::Protocol);
            const u8 kind = (*frame)[0];
            if (kind == CTRL_PEER_LEFT) return {Incoming::Kind::PeerLeft, {}};
            if (kind == CTRL_ERROR) {
                throw Error("релей сообщил об ошибке: " + std::string(frame->begin() + 1, frame->end()));
            }
            if (kind < REC_MIN || kind > REC_MAX) throw CryptoError(CryptoErrorKind::Protocol);
            auto [rec_kind, data] = open_with(cipher, aad, frame->data(), frame->size());
            if (rec_kind == KIND_NICK) {
                if (have_nick || !valid_utf8(data)) throw CryptoError(CryptoErrorKind::Protocol);
                std::string err;
                auto nick = validate_nick(data, err);
                if (!nick) throw CryptoError(CryptoErrorKind::Protocol);
                peer_nick = *nick;
                have_nick = true;
                return {Incoming::Kind::Nick, peer_nick};
            }
            if (rec_kind == KIND_TEXT) {
                if (!have_nick || !valid_utf8(data)) throw CryptoError(CryptoErrorKind::Protocol);
                return {Incoming::Kind::Text, sanitize(data, MAX_MESSAGE_CHARS, true)};
            }
            throw CryptoError(CryptoErrorKind::Protocol);
        }
    }
};

// ===========================================================================
// Перенос строк для интерфейса
// ===========================================================================

// Переносит текст по ширине width (в колонках терминала).
// Первая строка каждого абзаца начинается с first_prefix, продолжения — с
// cont_prefix. Пустые абзацы (в т.ч. от '\n') дают пустую строку с префиксом.
// Длинные слова режутся по символам; пробелы между словами — одиночные.
inline std::vector<std::string> wrap_lines(const std::string& text, size_t width, const std::string& first_prefix,
                                           const std::string& cont_prefix) {
    if (width == 0) width = 1;
    std::vector<std::string> out;
    std::vector<std::string> paragraphs;
    {
        size_t start = 0;
        for (size_t i = 0; i <= text.size(); ++i) {
            if (i == text.size() || text[i] == '\n') {
                paragraphs.push_back(text.substr(start, i - start));
                start = i + 1;
            }
        }
    }
    bool first_line = true;
    for (const std::string& para : paragraphs) {
        std::vector<std::string> words;
        size_t pos = 0;
        while (pos < para.size()) {
            size_t next = para.find(' ', pos);
            if (next == std::string::npos) next = para.size();
            if (next > pos) words.push_back(para.substr(pos, next - pos));
            pos = next + 1;
        }
        std::string line = first_line ? first_prefix : cont_prefix;
        first_line = false;
        if (words.empty()) {
            out.push_back(line);
            continue;
        }
        size_t pref_w = display_width(line);
        size_t avail = width > pref_w ? width - pref_w : 1;
        size_t line_w = 0; // ширина содержимого после префикса
        bool has_word = false;
        for (const std::string& word : words) {
            const size_t ww = display_width(word);
            if (has_word && line_w + 1 + ww <= avail) {
                line.push_back(' ');
                line += word;
                line_w += 1 + ww;
                continue;
            }
            if (has_word) {
                out.push_back(line);
                line = cont_prefix;
                pref_w = display_width(line);
                avail = width > pref_w ? width - pref_w : 1;
                line_w = 0;
                has_word = false;
            }
            if (ww <= avail) {
                line += word;
                line_w = ww;
                has_word = true;
                continue;
            }
            // Жёсткий перенос длинного слова по символам.
            std::string chunk;
            size_t chunk_w = 0;
            size_t p = 0;
            while (p < word.size()) {
                size_t ps = p;
                uint32_t cp;
                if (!utf8_next(word, p, cp)) break;
                const size_t cw = (size_t)cp_width(cp);
                if (!chunk.empty() && chunk_w + cw > avail) {
                    out.push_back(line + chunk);
                    line = cont_prefix;
                    pref_w = display_width(line);
                    avail = width > pref_w ? width - pref_w : 1;
                    chunk.clear();
                    chunk_w = 0;
                }
                chunk.append(word, ps, p - ps);
                chunk_w += cw;
            }
            if (!chunk.empty()) {
                line += chunk;
                line_w = chunk_w;
                has_word = true;
            }
        }
        out.push_back(line);
    }
    if (out.empty()) out.push_back(first_prefix);
    return out;
}

// Обрезает строку до width колонок (по границе символов).
inline std::string truncate_display(std::string_view s, size_t width) {
    std::string out;
    size_t w = 0, pos = 0;
    uint32_t cp;
    while (pos < s.size() && utf8_next(s, pos, cp)) {
        size_t cw = (size_t)cp_width(cp);
        if (w + cw > width) break;
        append_utf8(out, cp);
        w += cw;
    }
    return out;
}

// ===========================================================================
// Построчный режим (--plain, конвейеры, не-TTY)
// ===========================================================================

struct PlainShared {
    FrameConn& conn;
    SessionSender sender;
    std::atomic<bool> stop{false};
    std::atomic<bool> ended{false};
    std::mutex out_m;
    std::mutex nick_m;
    std::string peer_nick = "собеседник";
    int exit_code = 0;

    PlainShared(FrameConn& c, CipherState&& sk, const Arr<HASH_LEN>& aad) : conn(c), sender(c, std::move(sk), aad) {}
    PlainShared(const PlainShared&) = delete;
    PlainShared& operator=(const PlainShared&) = delete;
    ~PlainShared() { wipe_string(peer_nick); }
};

inline void plain_say(PlainShared& sh, const std::string& text) {
    std::lock_guard<std::mutex> lk(sh.out_m);
    std::fwrite(text.data(), 1, text.size(), stdout);
    std::fflush(stdout);
}

// Возвращает код выхода: 0 — штатное завершение, 1 — ошибка сессии.
inline int run_plain(FrameConn& conn, TransportKeys&& keys, Role role, const std::string& my_nick,
                     const std::string& link_desc) {
    CipherState sk, rk;
    Arr<HASH_LEN> aad = keys.transcript();
    std::string fp = format_fingerprint(aad);
    keys.split(sk, rk);

    auto sh = std::make_shared<PlainShared>(conn, std::move(sk), aad);
    auto receiver = std::make_unique<SessionReceiver>(conn, std::move(rk), aad);
    crypto_wipe(aad.data(), aad.size());

    plain_say(*sh, fmt("hashChat — защищённый чат\nКанал: %s | роль: %s | отпечаток ключа: %s\n"
                       "Сверьте отпечаток с собеседником. Команды: /quit, /exit (Ctrl+C).\n\n",
                       link_desc.c_str(), role_name(role).c_str(), fp.c_str()));

    // Ник отправляется первым защищённым сообщением.
    sh->sender.send_nick(my_nick);

    std::thread receiver_thread([sh, recv = std::move(receiver)]() mutable {
        try {
            for (;;) {
                Incoming inc = recv->recv();
                if (sh->stop) return;
                if (inc.kind == Incoming::Kind::Nick) {
                    {
                        std::lock_guard<std::mutex> lk(sh->nick_m);
                        sh->peer_nick = inc.value;
                    }
                    plain_say(*sh, "\n* Собеседник: " + inc.value + ". Соединение установлено, шифрование активно.\n> ");
                    wipe_string(inc.value);
                } else if (inc.kind == Incoming::Kind::Text) {
                    std::string nick;
                    {
                        std::lock_guard<std::mutex> lk(sh->nick_m);
                        nick = sh->peer_nick;
                    }
                    plain_say(*sh, "\n" + nick + ": " + inc.value + "\n> ");
                    wipe_string(inc.value);
                    wipe_string(nick);
                } else {
                    sh->ended = true;
                    plain_say(*sh, "\n* Собеседник вышел. Комната закрыта.\n");
                    return;
                }
            }
        } catch (const std::exception& e) {
            if (sh->stop) return;
            sh->ended = true;
            sh->exit_code = 1;
            plain_say(*sh, fmt("\n* Ошибка: %s\n", e.what()));
        }
    });

    plain_say(*sh, "> ");
    std::string line;
    while (!sh->ended) {
        if (!std::getline(std::cin, line)) break;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line == "/quit" || line == "/exit") {
            wipe_string(line);
            break;
        }
        if (sh->ended) {
            wipe_string(line);
            break;
        }
        if (line.empty()) {
            plain_say(*sh, "> ");
            continue;
        }
        if (!valid_utf8(line)) line = sanitize(line, MAX_MESSAGE_CHARS, true);
        std::string text = sanitize(clamp_message(line), MAX_MESSAGE_CHARS, true);
        wipe_string(line);
        if (text.empty()) {
            plain_say(*sh, "> ");
            continue;
        }
        try {
            sh->sender.send_text(text);
        } catch (const std::exception& e) {
            wipe_string(text);
            plain_say(*sh, fmt("\n* Ошибка отправки: %s\n", e.what()));
            sh->exit_code = 1;
            break;
        }
        wipe_string(text);
        plain_say(*sh, "> ");
    }
    sh->stop = true;
    conn.close();
    receiver_thread.join();
    wipe_string(sh->peer_nick);
    wipe_string(fp);
    return sh->exit_code;
}

// ===========================================================================
// Полноэкранный TUI (Win32 Console API + VT-последовательности)
// ===========================================================================

enum class EntryKind { System, Own, Peer };
struct TuiEntry {
    EntryKind kind;
    std::string text;
};

struct UiQueue {
    std::mutex m;
    std::deque<Incoming> q;
    bool error = false;
    std::string err_text;
};

inline bool stdin_is_console() {
    HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    return h != INVALID_HANDLE_VALUE && h != nullptr && GetConsoleMode(h, &mode) != 0;
}
inline bool stdout_is_console() {
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 0;
    return h != INVALID_HANDLE_VALUE && h != nullptr && GetConsoleMode(h, &mode) != 0;
}

// Стили строк (24-битный цвет).
inline const char* tui_style(EntryKind k) {
    switch (k) {
        case EntryKind::System: return "\x1b[3m\x1b[38;2;150;158;172m";
        case EntryKind::Own: return "\x1b[38;2;130;200;255m";
        case EntryKind::Peer: return "\x1b[38;2;226;232;240m";
    }
    return "";
}

inline int run_tui(FrameConn& conn, TransportKeys&& keys, const std::string& my_nick) {
    ensure_console_cp();
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD in_mode = 0, out_mode = 0;
    if (hIn == INVALID_HANDLE_VALUE || hOut == INVALID_HANDLE_VALUE || !GetConsoleMode(hIn, &in_mode) ||
        !GetConsoleMode(hOut, &out_mode)) {
        fail("полноэкранный режим требует терминал; используйте --plain");
    }
    if (!SetConsoleMode(hOut, out_mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING)) {
        fail("терминал не поддерживает VT-последовательности; используйте --plain");
    }
    const DWORD raw_in_mode = (in_mode & ~(DWORD)(ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT |
                                                   ENABLE_MOUSE_INPUT)) |
                              ENABLE_WINDOW_INPUT;
    if (!SetConsoleMode(hIn, raw_in_mode)) {
        SetConsoleMode(hOut, out_mode);
        fail("не удалось переключить терминал в режим сырого ввода");
    }

    struct ConsoleGuard {
        HANDLE h_in, h_out;
        DWORD in_mode, out_mode;
        ~ConsoleGuard() {
            std::fwrite("\x1b[0m\x1b[?25h\x1b[?1049l", 1, std::strlen("\x1b[0m\x1b[?25h\x1b[?1049l"), stdout);
            std::fflush(stdout);
            SetConsoleMode(h_in, in_mode);
            SetConsoleMode(h_out, out_mode);
        }
    } guard{hIn, hOut, in_mode, out_mode};

    auto term_write = [](std::string_view s) {
        std::fwrite(s.data(), 1, s.size(), stdout);
        std::fflush(stdout);
    };
    term_write("\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H");

    CipherState sk, rk;
    Arr<HASH_LEN> aad = keys.transcript();
    std::string fp = format_fingerprint(aad);
    keys.split(sk, rk);
    SessionSender sender(conn, std::move(sk), aad);
    auto recv_ptr = std::make_unique<SessionReceiver>(conn, std::move(rk), aad);
    crypto_wipe(aad.data(), aad.size());
    sender.send_nick(my_nick);

    auto ui = std::make_shared<UiQueue>();
    std::thread receiver_thread([ui, recv = std::move(recv_ptr)]() mutable {
        for (;;) {
            try {
                Incoming inc = recv->recv();
                const bool left = inc.kind == Incoming::Kind::PeerLeft;
                {
                    std::lock_guard<std::mutex> lk(ui->m);
                    ui->q.push_back(std::move(inc));
                }
                if (left) return;
            } catch (const std::exception& e) {
                std::lock_guard<std::mutex> lk(ui->m);
                ui->error = true;
                ui->err_text = e.what();
                return;
            }
        }
    });

    // --- Состояние интерфейса ------------------------------------------------
    struct State {
        std::deque<TuiEntry> entries;
        std::vector<uint32_t> input;
        size_t cursor = 0;
        size_t scroll = 0; // на сколько строк прокручена история вверх от конца
        std::string peer_nick = "собеседник";
        bool have_nick = false;
        bool ended = false;
        std::string end_message;
    } st;

    auto add_entry = [&](EntryKind k, std::string text) {
        st.entries.push_back(TuiEntry{k, std::move(text)});
        while (st.entries.size() > 500) st.entries.pop_front();
    };
    add_entry(EntryKind::System, "Соединение установлено. Шифрование активно; сверьте отпечаток ключа с собеседником.");

    // --- Отрисовка кадра -----------------------------------------------------
    auto render = [&]() {
        CONSOLE_SCREEN_BUFFER_INFO csbi;
        int width = 80, height = 24;
        if (GetConsoleScreenBufferInfo(hOut, &csbi)) {
            width = csbi.srWindow.Right - csbi.srWindow.Left + 1;
            height = csbi.srWindow.Bottom - csbi.srWindow.Top + 1;
        }
        if (width < 20) width = 20;
        if (height < 6) height = 6;
        const size_t body_rows = (size_t)(height - 2);

        struct WrappedLine {
            std::string text;
            const char* style;
        };
        std::vector<WrappedLine> lines;
        for (const TuiEntry& e : st.entries) {
            std::string prefix;
            if (e.kind == EntryKind::System) prefix = "• ";
            else if (e.kind == EntryKind::Own) prefix = "Вы: ";
            else prefix = st.peer_nick + ": ";
            std::string cont(display_width(prefix), ' ');
            for (std::string& l : wrap_lines(e.text, (size_t)width - 1, prefix, cont)) {
                lines.push_back(WrappedLine{std::move(l), tui_style(e.kind)});
            }
        }

        const size_t total = lines.size();
        const size_t max_scroll = total > body_rows ? total - body_rows : 0;
        if (st.scroll > max_scroll) st.scroll = max_scroll;
        const size_t start = total > body_rows ? total - body_rows - st.scroll : 0;

        std::string out;
        out.reserve(4096 + total * 8);

        // Заголовок
        std::string header = " hashChat │ вы: " + my_nick + " │ собеседник: " + st.peer_nick + " │ ключ: " + fp;
        if (st.scroll > 0) header += fmt(" │ ↑%zu", st.scroll);
        header = truncate_display(header, (size_t)width);
        size_t hw = display_width(header);
        if (hw < (size_t)width) header.append((size_t)width - hw, ' ');
        out += "\x1b[0m\x1b[1;1H\x1b[2K\x1b[1m\x1b[38;2;230;236;245m\x1b[48;2;28;38;60m";
        out += header;
        out += "\x1b[0m";

        // История
        for (size_t r = 0; r < body_rows; ++r) {
            out += fmt("\x1b[%zu;1H\x1b[2K\x1b[0m", r + 2);
            const size_t idx = start + r;
            if (idx < total) {
                out += lines[idx].style;
                out += lines[idx].text;
                out += "\x1b[0m";
            }
        }

        // Строка ввода (нижняя)
        const size_t avail = (size_t)width > 2 ? (size_t)width - 2 : 1;
        const size_t max_before = avail > 0 ? avail - 1 : 0;
        size_t start_cp = st.cursor;
        size_t before_w = 0;
        while (start_cp > 0) {
            const size_t cw = (size_t)cp_width(st.input[start_cp - 1]);
            if (before_w + cw > max_before) break;
            before_w += cw;
            --start_cp;
        }
        std::string shown;
        size_t shown_w = 0;
        for (size_t i = start_cp; i < st.input.size(); ++i) {
            const size_t cw = (size_t)cp_width(st.input[i]);
            if (shown_w + cw > avail) break;
            append_utf8(shown, st.input[i]);
            shown_w += cw;
        }
        std::string input_line = "› " + shown;
        const size_t used_w = 2 + shown_w;
        if (used_w < (size_t)width) input_line.append((size_t)width - used_w, ' ');
        out += fmt("\x1b[%d;1H\x1b[2K\x1b[0m\x1b[38;2;230;236;245m\x1b[48;2;22;28;40m", height);
        out += input_line;
        out += "\x1b[0m";
        if (!st.ended) {
            const int cursor_col = (int)(1 + 2 + before_w);
            out += fmt("\x1b[%d;%dH\x1b[?25h", height, cursor_col);
        } else {
            out += "\x1b[?25l";
        }
        term_write(out);
        // Строки кадра содержат открытый текст переписки — затираем после вывода.
        wipe_string(out);
        wipe_string(header);
        wipe_string(shown);
        wipe_string(input_line);
        for (auto& l : lines) wipe_string(l.text);
    };

    // --- Действия ------------------------------------------------------------
    bool quit = false;
    auto set_ended = [&](std::string message) {
        if (st.ended) return;
        st.ended = true;
        st.end_message = std::move(message);
        add_entry(EntryKind::System, st.end_message);
    };

    auto send_current = [&]() {
        if (st.input.empty()) return;
        std::string raw;
        for (uint32_t cp : st.input) append_utf8(raw, cp);
        st.input.clear();
        st.cursor = 0;
        st.scroll = 0;
        std::string cmd = trim_ascii(raw);
        if (cmd == "/quit" || cmd == "/exit") {
            wipe_string(raw);
            wipe_string(cmd);
            quit = true;
            return;
        }
        std::string text = sanitize(raw, MAX_MESSAGE_CHARS, true);
        wipe_string(raw);
        wipe_string(cmd);
        if (text.empty()) return;
        try {
            sender.send_text(text);
            add_entry(EntryKind::Own, text);
        } catch (const std::exception& e) {
            wipe_string(text);
            set_ended(fmt("Ошибка отправки: %s. Нажмите любую клавишу для выхода.", e.what()));
            return;
        }
        wipe_string(text);
    };

    render();

    // --- Цикл событий --------------------------------------------------------
    bool dirty = false;
    int exit_code = 0;
    uint32_t pending_high = 0;

    while (!quit) {
        const DWORD wr = WaitForSingleObject(hIn, 25);
        if (wr == WAIT_OBJECT_0) {
            DWORD avail = 0;
            while (GetNumberOfConsoleInputEvents(hIn, &avail) && avail > 0) {
                INPUT_RECORD recs[64];
                DWORD n = 0;
                if (!ReadConsoleInputW(hIn, recs, 64, &n) || n == 0) break;
                for (DWORD i = 0; i < n && !quit; ++i) {
                    const INPUT_RECORD& r = recs[i];
                    if (r.EventType == WINDOW_BUFFER_SIZE_EVENT) {
                        dirty = true;
                        continue;
                    }
                    if (r.EventType != KEY_EVENT || !r.Event.KeyEvent.bKeyDown) continue;
                    const KEY_EVENT_RECORD& k = r.Event.KeyEvent;
                    const DWORD ctrl = k.dwControlKeyState;
                    const bool ctrl_only = (ctrl & (LEFT_CTRL_PRESSED | RIGHT_CTRL_PRESSED)) != 0 &&
                                           (ctrl & (LEFT_ALT_PRESSED | RIGHT_ALT_PRESSED)) == 0;
                    const wchar_t ch = k.uChar.UnicodeChar;
                    if (st.ended) {
                        // Любая клавиша после завершения сессии — выход из чата.
                        quit = true;
                        continue;
                    }
                    if (ch == 0x03 && ctrl_only) {
                        quit = true;
                        continue;
                    }
                    switch (k.wVirtualKeyCode) {
                        case VK_RETURN:
                            send_current();
                            dirty = true;
                            continue;
                        case VK_BACK:
                            if (st.cursor > 0) {
                                st.input.erase(st.input.begin() + (ptrdiff_t)(st.cursor - 1));
                                --st.cursor;
                                dirty = true;
                            }
                            continue;
                        case VK_DELETE:
                            if (st.cursor < st.input.size()) {
                                st.input.erase(st.input.begin() + (ptrdiff_t)st.cursor);
                                dirty = true;
                            }
                            continue;
                        case VK_LEFT:
                            if (st.cursor > 0) {
                                --st.cursor;
                                dirty = true;
                            }
                            continue;
                        case VK_RIGHT:
                            if (st.cursor < st.input.size()) {
                                ++st.cursor;
                                dirty = true;
                            }
                            continue;
                        case VK_HOME:
                            st.cursor = 0;
                            dirty = true;
                            continue;
                        case VK_END:
                            st.cursor = st.input.size();
                            dirty = true;
                            continue;
                        case VK_UP:
                            st.scroll += 1;
                            dirty = true;
                            continue;
                        case VK_DOWN:
                            if (st.scroll > 0) --st.scroll;
                            dirty = true;
                            continue;
                        case VK_PRIOR:
                            st.scroll += 10;
                            dirty = true;
                            continue;
                        case VK_NEXT:
                            st.scroll = st.scroll > 10 ? st.scroll - 10 : 0;
                            dirty = true;
                            continue;
                        default:
                            break;
                    }
                    if (ctrl_only && ch >= 1 && ch < 0x20) continue; // прочие Ctrl-сочетания игнорируем
                    uint32_t cp = 0;
                    if (ch >= 0xD800 && ch <= 0xDBFF) {
                        pending_high = ch;
                        continue;
                    }
                    if (ch >= 0xDC00 && ch <= 0xDFFF) {
                        if (!pending_high) continue;
                        cp = 0x10000 + (((uint32_t)pending_high - 0xD800) << 10) + ((uint32_t)ch - 0xDC00);
                        pending_high = 0;
                    } else {
                        pending_high = 0;
                        cp = (uint32_t)ch;
                    }
                    if (cp == 0 || cp == '\r' || cp == '\n') continue;
                    if (is_control_cp(cp) || is_bidi_control(cp)) continue;
                    if (st.input.size() >= MAX_MESSAGE_CHARS) continue;
                    st.input.insert(st.input.begin() + (ptrdiff_t)st.cursor, cp);
                    ++st.cursor;
                    st.scroll = 0;
                    dirty = true;
                }
            }
        }

        // События от сети
        std::deque<Incoming> incoming;
        bool net_err = false;
        std::string net_err_text;
        {
            std::lock_guard<std::mutex> lk(ui->m);
            incoming.swap(ui->q);
            if (ui->error) {
                net_err = true;
                net_err_text = ui->err_text;
                ui->error = false;
                ui->err_text.clear();
            }
        }
        for (Incoming& inc : incoming) {
            if (inc.kind == Incoming::Kind::Nick) {
                st.peer_nick = inc.value;
                st.have_nick = true;
                add_entry(EntryKind::System, "Собеседник: " + inc.value + ". Обмен ключами завершён.");
                dirty = true;
            } else if (inc.kind == Incoming::Kind::Text) {
                add_entry(EntryKind::Peer, inc.value);
                dirty = true;
            } else {
                set_ended("Собеседник вышел. Комната закрыта. Нажмите любую клавишу для выхода.");
                dirty = true;
            }
            wipe_string(inc.value);
        }
        if (net_err) {
            exit_code = 1;
            set_ended(fmt("Ошибка: %s. Нажмите любую клавишу для выхода.", net_err_text.c_str()));
            wipe_string(net_err_text);
            dirty = true;
        }
        if (dirty) {
            render();
            dirty = false;
        }
    }
    conn.close();
    receiver_thread.join();
    // Стираем историю переписки, ники и незавершённый ввод из памяти сразу
    // после завершения сессии.
    for (auto& e : st.entries) wipe_string(e.text);
    st.entries.clear();
    if (!st.input.empty()) crypto_wipe(st.input.data(), st.input.size() * sizeof(uint32_t));
    st.input.clear();
    wipe_string(st.peer_nick);
    wipe_string(st.end_message);
    wipe_string(fp);
    {
        std::lock_guard<std::mutex> lk(ui->m);
        for (auto& inc : ui->q) wipe_string(inc.value);
        ui->q.clear();
        wipe_string(ui->err_text);
    }
    return exit_code;
}

// ===========================================================================
// CLI, меню и сценарии «создать комнату» / «войти по коду»
// ===========================================================================

constexpr const char* VERSION_STRING = "hashchat 1.1.0 (C++20, Monocypher 4.0.2)";
constexpr const char* DEFAULT_RELAY_ADDR = "127.0.0.1:47474";
constexpr const char* DEFAULT_LISTEN_ADDR = "0.0.0.0:47474";

// ASCII-логотип названия приложения, печатается при запуске клиента.
constexpr const char* STARTUP_TITLE_ART = R"HC( _   _           _     ____ _           _   
| | | | __ _ ___| |__ / ___| |__   __ _| |_ 
| |_| |/ _` / __| '_ \| |   | '_ \ / _` | __|
|  _  | (_| \__ \ | | | |___| | | | (_| | |_ 
|_| |_|\__,_|___/_| |_|\____|_| |_|\__,_|\__|
)HC";

// Эмблема, печатается при запуске под логотипом.
constexpr const char* STARTUP_EMBLEM_ART = R"HC(_--_                                     _--_
/#()# #\         0             0         /# #()#\
|()##  \#\_       \           /       _/#/  ##()|
|#()##-=###\_      \         /      _/###=-##()#|
 \#()#-=##  #\_     \       /     _/#  ##=-#()#/
  |#()#--==### \_    \     /    _/ ###==--#()#|
  |#()##--=#    #\_   \!!!/   _/#    #=--##()#|
   \#()##---===####\   O|O   /####===---##()#/
    |#()#____==#####\ / Y \ /#####==____#()#|
     \###______######|\/#\/|######______###/
        ()#O#/      ##\_#_/##      \#O#()
       ()#O#(__-===###/ _ \###===-__)#O#()
      ()#O#(   #  ###_(_|_)_###  #   )#O#()
      ()#O(---#__###/ (_|_) \###__#---)O#()
      ()#O#( / / ##/  (_|_)  \## \ \ )#O#()
      ()##O#\_/  #/   (_|_)   \#  \_/#O##()
       \)##OO#\ -)    (_|_)    (- /#OO##(/
        )//##OOO*|    / | \    |*OOO##\\(
        |/_####_/    ( /X\ )    \_####_\|
       /X/ \__/       \___/       \__/ \X\
      (#/                               \#)
)HC";

struct Options {
    bool plain = false;
    bool tui = false;
    bool p2p = false;
    bool no_stun = false;
    std::string stun;
    std::string relay;
    bool relay_set = false;
    std::string socks5; // адрес SOCKS5-прокси (например, Tor 127.0.0.1:9050)
    std::string listen = DEFAULT_LISTEN_ADDR;
};

inline void println(const std::string& s) {
    std::fwrite(s.data(), 1, s.size(), stdout);
    std::fputc('\n', stdout);
    std::fflush(stdout);
}

inline void print_startup_art() {
    std::fputs("\n", stdout);
    std::fputs(STARTUP_TITLE_ART, stdout);
    std::fputs("\n", stdout);
    std::fputs(STARTUP_EMBLEM_ART, stdout);
    std::fputs("\n", stdout);
    std::fflush(stdout);
}

inline bool prompt_line(const std::string& prompt, std::string& out) {
    std::fwrite(prompt.data(), 1, prompt.size(), stdout);
    std::fflush(stdout);
    if (!std::getline(std::cin, out)) return false;
    if (!out.empty() && out.back() == '\r') out.pop_back();
    return true;
}

inline bool is_loopback_host(const std::string& host) {
    if (host == "localhost" || host == "::1") return true;
    if (host.rfind("127.", 0) == 0) return true;
    return false;
}

// IPv4-адреса локальных интерфейсов этой машины (без link-local и loopback).
inline std::vector<std::string> local_ipv4_addresses() {
    std::vector<std::string> out;
    char host[256];
    if (gethostname(host, sizeof(host)) != 0) return out;
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    if (getaddrinfo(host, nullptr, &hints, &res) != 0) return out;
    for (addrinfo* ai = res; ai; ai = ai->ai_next) {
        if (ai->ai_family != AF_INET) continue;
        char buf[INET_ADDRSTRLEN] = {0};
        sockaddr_in* sin = (sockaddr_in*)ai->ai_addr;
        if (!inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf))) continue;
        std::string ip = buf;
        if (ip.rfind("127.", 0) == 0 || ip == "0.0.0.0" || ip.rfind("169.254.", 0) == 0) continue;
        bool dup = false;
        for (const auto& e : out)
            if (e == ip) dup = true;
        if (!dup) out.push_back(ip);
    }
    freeaddrinfo(res);
    return out;
}

// Первый подходящий локальный IPv4-адрес (для кода комнаты во встроенном режиме).
inline std::string lan_ipv4() {
    std::string preferred, other;
    for (const auto& ip : local_ipv4_addresses()) {
        if (ip.rfind("192.168.", 0) == 0 || ip.rfind("10.", 0) == 0) {
            if (preferred.empty()) preferred = ip;
        } else if (other.empty()) {
            other = ip;
        }
    }
    return !preferred.empty() ? preferred : other;
}

// Указывает ли адрес на эту же машину: loopback или один из её локальных IPv4-адресов.
// Нужно, чтобы встроенный релей поднимался только для заведомо локального адреса,
// а не для недоступного внешнего/чужого релея.
inline bool is_local_host(const std::string& host) {
    if (is_loopback_host(host)) return true;
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    if (getaddrinfo(host.c_str(), nullptr, &hints, &res) != 0 || !res) {
        if (res) freeaddrinfo(res);
        return false;
    }
    const std::vector<std::string> local = local_ipv4_addresses();
    bool found = false;
    for (addrinfo* ai = res; ai && !found; ai = ai->ai_next) {
        if (ai->ai_family != AF_INET) continue;
        char buf[INET_ADDRSTRLEN] = {0};
        sockaddr_in* sin = (sockaddr_in*)ai->ai_addr;
        if (!inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf))) continue;
        const std::string ip = buf;
        if (ip == "0.0.0.0") continue;
        for (const auto& l : local) {
            if (l == ip) {
                found = true;
                break;
            }
        }
    }
    freeaddrinfo(res);
    return found;
}

inline std::optional<std::string> ask_nick() {
    std::string line, err;
    for (;;) {
        if (!prompt_line("Ваш ник: ", line)) return std::nullopt;
        auto nick = validate_nick(line, err);
        if (nick) return nick;
        println("Ошибка: " + err + ". Попробуйте ещё раз.");
    }
}

inline bool should_use_tui(const Options& opt) {
    if (opt.plain) return false;
    if (opt.tui) return true;
    return stdin_is_console() && stdout_is_console();
}

// Запускает выбранный интерфейс чата. Возвращает код выхода сессии.
inline int start_chat(FrameConn& conn, TransportKeys&& keys, Role role, const std::string& my_nick,
                      const std::string& link_desc, const Options& opt) {
    // run_tui проверяет терминал до того, как заберёт ключи, поэтому при сбое
    // инициализации в автоматическом режиме можно безопасно откатиться в --plain.
    if (should_use_tui(opt)) {
        try {
            return run_tui(conn, std::move(keys), my_nick);
        } catch (const Error& e) {
            if (opt.tui) {
                println(std::string("Ошибка: ") + e.what());
                return 1;
            }
            println(std::string("Полноэкранный режим недоступен (") + e.what() + "), перехожу в построчный.");
        }
    }
    return run_plain(conn, std::move(keys), role, my_nick, link_desc);
}

// Сценарий «1»: создать комнату. Хост. Если релей недоступен, поднимается
// встроенный релей на том же порту.
inline int run_create(const Options& opt) {
    auto nick = ask_nick();
    if (!nick) return 0;

    std::string addr = opt.relay.empty() ? std::string(DEFAULT_RELAY_ADDR) : opt.relay;
    std::string host, port, line;
    for (;;) {
        if (!prompt_line(fmt("Адрес релея [%s]: ", addr.c_str()), line)) return 0;
        std::string t = trim_ascii(line);
        if (!t.empty()) addr = t;
        if (split_host_port(addr, host, port) && !host.empty()) break;
        println("Ошибка: адрес должен быть в виде host:port, например 192.168.1.10:47474");
    }

    Arr<ROOM_ID_LEN> room_id{};
    Arr<PSK_LEN> psk{};
    fill_random(room_id.data(), room_id.size());
    fill_random(psk.data(), psk.size());

    std::optional<Joined> joined;
    std::string code_addr = addr;
    try {
        joined.emplace(join_room(addr, room_id, opt.socks5));
    } catch (const ConnectError& e) {
        if (!opt.socks5.empty()) {
            wipe(psk.data(), psk.size());
            println(std::string("Ошибка: ") + e.what());
            println("Проверьте, что SOCKS5-прокси (например, Tor на 127.0.0.1:9050) запущен и релей доступен через него. "
                    "В режиме --socks5/--tor встроенный релей не поднимается.");
            return 1;
        }
        if (!is_local_host(host)) {
            wipe(psk.data(), psk.size());
            println(std::string("Ошибка: ") + e.what());
            println("Релей по этому адресу недоступен с этой машины. Проверьте адрес и что релей запущен, "
                    "либо укажите 127.0.0.1 (или локальный IP этой машины), чтобы поднять встроенный релей.");
            return 1;
        }
        println(fmt("Релей %s недоступен — запускаю встроенный релей на порту %s…", addr.c_str(), port.c_str()));
        try {
            start_relay("0.0.0.0:" + port);
        } catch (const std::exception& e2) {
            wipe(psk.data(), psk.size());
            println(fmt("Ошибка: не удалось запустить встроенный релей (%s).", e2.what()));
            println("Запустите релей отдельно: hashchat relay --listen 0.0.0.0:" + port +
                    " — или укажите адрес уже работающего релея.");
            return 1;
        }
        joined.emplace(join_room("127.0.0.1:" + port, room_id));
        if (is_loopback_host(host)) {
            std::string lan = lan_ipv4();
            if (!lan.empty()) {
                code_addr = lan + ":" + port;
                println(fmt("В коде указан локальный адрес этого компьютера: %s", code_addr.c_str()));
                println("Он подойдёт другой машине в той же сети (или при проброшенном порте). Для интернета используйте отдельный релей.");
            } else {
                println("Внимание: локальный IP не найден — код будет работать только на этом компьютере.");
            }
        }
    } catch (const std::exception& e) {
        wipe(psk.data(), psk.size());
        println(std::string("Ошибка: ") + e.what());
        return 1;
    }

    if (joined->role != Role::Host) {
        joined->conn.close();
        wipe(psk.data(), psk.size());
        println("Ошибка: релей не выдал роль хоста для новой комнаты.");
        return 1;
    }

    RoomCode code(code_addr, room_id, psk);
    std::string code_text = code.encode();
    wipe(psk.data(), psk.size());

    println("");
    println("Код комнаты (одноразовый и содержит секретный ключ — передайте его собеседнику защищённым способом):");
    println("");
    println("  " + code_text);
    println("");
    wipe_string(code_text);
    println("Собеседник: нажмите 2 и вставьте код. Ожидание собеседника… (Ctrl+C — отмена)");

    try {
        wait_for_peer(joined->conn);
        println("Собеседник подключился. Выполняется рукопожатие…");
        // psk выше уже затёрт после кодирования: актуальная копия хранится в code.
        TransportKeys keys = handshake(joined->conn, Role::Host, code.psk);
        crypto_wipe(code.psk.data(), code.psk.size());
        wipe(psk.data(), psk.size());
        return start_chat(joined->conn, std::move(keys), Role::Host, *nick, code_addr, opt);
    } catch (const std::exception& e) {
        wipe(psk.data(), psk.size());
        println(std::string("Ошибка: ") + e.what());
        return 1;
    }
}

// Сценарий «2»: войти по коду. Гость.
inline int run_join(const Options& opt) {
    std::string line;
    if (!prompt_line("Код комнаты: ", line)) return 0;

    RoomCode code;
    try {
        code = RoomCode::decode(line);
    } catch (const CodeError& e) {
        wipe_string(line);
        println(std::string("Ошибка: ") + e.what());
        return 1;
    }
    wipe_string(line);

    auto nick = ask_nick();
    if (!nick) return 0;

    std::optional<Joined> joined;
    try {
        joined.emplace(join_room(code.relay, code.room_id, opt.socks5));
    } catch (const ConnectError& e) {
        println(std::string("Ошибка: ") + e.what());
        println("Проверьте, что релей из кода запущен и доступен с этой машины.");
        return 1;
    } catch (const std::exception& e) {
        println(std::string("Ошибка: ") + e.what());
        return 1;
    }

    if (joined->role != Role::Guest) {
        joined->conn.close();
        println("Комната по этому коду ещё не создана или уже закрыта. Хост должен создать комнату и оставаться на связи.");
        return 1;
    }

    println("Комната найдена. Ожидание подтверждения хоста…");
    try {
        wait_for_peer(joined->conn);
        println("Хост на связи. Выполняется рукопожатие…");
        TransportKeys keys = handshake(joined->conn, Role::Guest, code.psk);
        crypto_wipe(code.psk.data(), code.psk.size());
        return start_chat(joined->conn, std::move(keys), Role::Guest, *nick, code.relay, opt);
    } catch (const std::exception& e) {
        println(std::string("Ошибка: ") + e.what());
        return 1;
    }
}

// ===========================================================================
// Сценарий «3»: прямой P2P-чат (UDP hole punching + STUN, без релея и VPS)
// ===========================================================================

constexpr const char* P2P_PUNCH_FAIL_TEXT =
    "Ошибка: не удалось установить прямой канал (симметричный NAT/CGNAT или UDP заблокирован). "
    "Используйте релей (пункты 1–2) или объедините машины через Tailscale/ZeroTier.";

inline std::vector<std::string> p2p_stun_servers(const Options& opt) {
    if (opt.no_stun) return {};
    if (!opt.stun.empty()) return {opt.stun};
    return default_stun_servers();
}

struct ScopedBytesWipe {
    u8* p;
    size_t n;
    ~ScopedBytesWipe() { wipe(p, n); }
};

inline int run_p2p_host(const Options& opt) {
    auto nick = ask_nick();
    if (!nick) return 0;

    Arr<ROOM_ID_LEN> room_id{};
    Arr<PSK_LEN> psk{};
    fill_random(room_id.data(), room_id.size());
    fill_random(psk.data(), psk.size());
    ScopedBytesWipe psk_guard{psk.data(), psk.size()};

    SOCKET s = INVALID_SOCKET;
    try {
        uint16_t port = 0;
        s = open_udp_v4(port);
        const auto servers = p2p_stun_servers(opt);
        if (!servers.empty()) println("Определение внешнего адреса через STUN…");
        const P2PCandidateSet cs = gather_p2p_candidates(s, port, servers);
        if (!servers.empty() && !cs.public_found) {
            println("Внимание: STUN не ответил — в приглашении только локальные адреса (сработает в одной сети).");
        }
        std::string invite = encode_p2p_invite(cs.list, room_id, psk);
        println("");
        println("Код-приглашение (одноразовый и содержит секретный PSK — передайте собеседнику защищённым способом):");
        println("");
        println("  " + invite);
        println("");
        wipe_string(invite);
        println("Собеседник: нажмите 3 → 2, вставьте приглашение и верните вам код-ответ.");

        std::vector<P2PCandidate> peer_cands;
        Arr<ROOM_ID_LEN> peer_room{};
        std::string line;
        for (;;) {
            if (!prompt_line("Код-ответ собеседника: ", line)) {
                if (s != INVALID_SOCKET) closesocket(s);
                return 0;
            }
            try {
                decode_p2p_code(line, "hp2.", false, peer_cands, peer_room, nullptr);
            } catch (const CodeError& e) {
                wipe_string(line);
                println(std::string("Ошибка: ") + e.what());
                continue;
            }
            wipe_string(line);
            if (peer_room != room_id) {
                println("Ошибка: код-ответ относится к другому приглашению.");
                continue;
            }
            break;
        }

        println("Ожидание собеседника (пробивка NAT)…");
        auto peer_addr = p2p_punch(s, room_id, peer_cands, P2P_PUNCH_TIMEOUT_MS);
        if (!peer_addr) {
            closesocket(s);
            println(P2P_PUNCH_FAIL_TEXT);
            return 1;
        }
        const std::string peer_text = p2p_candidate_text(p2p_cand_from_sockaddr(*peer_addr));
        println("Прямой канал найден (" + peer_text + "). Выполняется рукопожатие…");

        P2PConn conn(s, *peer_addr, room_id);
        s = INVALID_SOCKET; // сокет теперь принадлежит conn
        TransportKeys keys = handshake(conn, Role::Host, psk);
        crypto_wipe(psk.data(), psk.size());
        return start_chat(conn, std::move(keys), Role::Host, *nick, "P2P " + peer_text, opt);
    } catch (const std::exception& e) {
        if (s != INVALID_SOCKET) closesocket(s);
        println(std::string("Ошибка: ") + e.what());
        return 1;
    }
}

inline int run_p2p_guest(const Options& opt) {
    std::string line;
    if (!prompt_line("Код-приглашение: ", line)) return 0;

    std::vector<P2PCandidate> host_cands;
    Arr<ROOM_ID_LEN> room_id{};
    Arr<PSK_LEN> psk{};
    ScopedBytesWipe psk_guard{psk.data(), psk.size()};
    try {
        decode_p2p_code(line, "hp1.", true, host_cands, room_id, &psk);
    } catch (const CodeError& e) {
        wipe_string(line);
        println(std::string("Ошибка: ") + e.what());
        return 1;
    }
    wipe_string(line);

    auto nick = ask_nick();
    if (!nick) return 0;

    SOCKET s = INVALID_SOCKET;
    try {
        uint16_t port = 0;
        s = open_udp_v4(port);
        const auto servers = p2p_stun_servers(opt);
        if (!servers.empty()) println("Определение внешнего адреса через STUN…");
        const P2PCandidateSet cs = gather_p2p_candidates(s, port, servers);
        if (!servers.empty() && !cs.public_found) {
            println("Внимание: STUN не ответил — в ответе только локальные адреса (сработает в одной сети).");
        }
        std::string reply = encode_p2p_reply(cs.list, room_id);
        println("");
        println("Код-ответ (передайте хосту; не закрывайте это окно):");
        println("");
        println("  " + reply);
        println("");
        wipe_string(reply);
        println("Ожидание собеседника (пробивка NAT)…");

        auto peer_addr = p2p_punch(s, room_id, host_cands, P2P_PUNCH_TIMEOUT_MS);
        if (!peer_addr) {
            closesocket(s);
            println(P2P_PUNCH_FAIL_TEXT);
            return 1;
        }
        const std::string peer_text = p2p_candidate_text(p2p_cand_from_sockaddr(*peer_addr));
        println("Прямой канал найден (" + peer_text + "). Выполняется рукопожатие…");

        P2PConn conn(s, *peer_addr, room_id);
        s = INVALID_SOCKET; // сокет теперь принадлежит conn
        TransportKeys keys = handshake(conn, Role::Guest, psk);
        crypto_wipe(psk.data(), psk.size());
        return start_chat(conn, std::move(keys), Role::Guest, *nick, "P2P " + peer_text, opt);
    } catch (const std::exception& e) {
        if (s != INVALID_SOCKET) closesocket(s);
        println(std::string("Ошибка: ") + e.what());
        return 1;
    }
}

inline int run_p2p(const Options& opt) {
    for (;;) {
        println("");
        println("Прямой P2P-чат (без релея и VPS; обмен двумя кодами через любой мессенджер)");
        println("  1 — создать приглашение (вы хост)");
        println("  2 — ввести приглашение (вы гость)");
        println("  q — назад");
        std::string choice;
        if (!prompt_line("Выбор: ", choice)) return 0;
        const std::string c = trim_ascii(choice);
        if (c == "1") {
            run_p2p_host(opt);
            if (std::cin.eof()) return 0;
        } else if (c == "2") {
            run_p2p_guest(opt);
            if (std::cin.eof()) return 0;
        } else if (c == "q" || c == "Q" || c == "0" || c == "exit" || c == "quit") {
            return 0;
        } else if (c.empty()) {
            continue;
        } else {
            println("Неизвестный выбор. Введите 1, 2 или q.");
        }
    }
}

inline int run_menu(const Options& opt) {
    for (;;) {
        println("");
        println("hashChat — защищённый чат");
        println("  1 — создать комнату (вы хост)");
        println("  2 — войти по коду (вы гость)");
        println("  3 — прямой P2P-чат (без сервера, обмен кодами)");
        println("  q — выход");
        std::string choice;
        if (!prompt_line("Выбор: ", choice)) return 0;
        const std::string c = trim_ascii(choice);
        if (c == "1") {
            run_create(opt);
            if (std::cin.eof()) return 0;
        } else if (c == "2") {
            run_join(opt);
            if (std::cin.eof()) return 0;
        } else if (c == "3") {
            run_p2p(opt);
            if (std::cin.eof()) return 0;
        } else if (c == "q" || c == "Q" || c == "0" || c == "exit" || c == "quit") {
            return 0;
        } else if (c.empty()) {
            continue;
        } else {
            println("Неизвестный выбор. Введите 1, 2, 3 или q.");
        }
    }
}

inline void print_help() {
    println("hashChat — защищённый терминальный чат для двух машин (C++20, Monocypher).");
    println("");
    println("Использование:");
    println("  hashchat                         меню: 1 — релей-комната, 2 — вход по коду, 3 — прямой P2P");
    println("  hashchat [client] [опции]        то же самое (явный режим клиента)");
    println("  hashchat --p2p                   сразу подменю прямого P2P-чата (без релея)");
    println("  hashchat relay [--listen H:P]    запустить релей (по умолчанию 0.0.0.0:47474)");
    println("");
    println("Опции клиента:");
    println("  --p2p               сразу открыть подменю прямого P2P-чата (UDP hole punching + STUN)");
    println("  --relay HOST:PORT   адрес релея, предлагаемый по умолчанию (или переменная HASHCHAT_RELAY)");
    println("  --socks5 HOST:PORT  подключение к релею через SOCKS5-прокси (Tor: 127.0.0.1:9050)");
    println("  --tor               то же, что --socks5 127.0.0.1:9050 (локальный Tor); несовместимо с --p2p");
    println("  --no-stun           не обращаться к STUN (только локальные адреса; LAN/офлайн)");
    println("  --stun HOST:PORT    свой STUN-сервер (RFC 5389) вместо встроенного списка");
    println("  --plain             построчный режим без полноэкранного интерфейса");
    println("  --tui               принудительно полноэкранный интерфейс");
    println("  -h, --help          эта справка");
    println("  -V, --version       версия");
    println("");
    println("Анонимность: --tor/--socks5 прячет IP клиента и адрес релея от локальной сети и провайдера через Tor.");
    println("Для скрытия IP обеих сторон релей можно опубликовать как Tor onion service (см. README).");
    println("P2P (--p2p) идёт напрямую по UDP и с Tor несовместим: он раскрывает IP собеседнику и сети.");
    println("");
    println("Как пользоваться:");
    println("  1. Релей-режим: хост: hashchat → 1 → ник → адрес релея (Enter — встроенный релей) → код;");
    println("     гость: hashchat → 2 → вставить код → ник → чат.");
    println("     Для интернета поднимите релей на машине с доступным адресом: hashchat relay --listen 0.0.0.0:47474");
    println("     и укажите этот адрес хосту (или задайте --relay / HASHCHAT_RELAY).");
    println("  2. Прямой P2P без релея и VPS: хост: 3 → 1 → ник → код hp1…; гость: 3 → 2 → вставить hp1… → ник → код hp2…;");
    println("     хост вставляет hp2… → стороны пробивают NAT и соединяются. Коды передаются любым мессенджером.");
    println("     STUN нужен только для узнавания внешнего адреса; при симметричном NAT/CGNAT прямой канал не встанет —");
    println("     тогда используйте релей или Tailscale/ZeroTier. --no-stun отключает STUN (только одна локальная сеть).");
    println("");
    println("Безопасность: E2E-шифрование XChaCha20-Poly1305; ключи из X25519 + PSK из кода (X25519 не защищён от квантового противника).");
    println("Релей видит только размеры/время кадров; STUN узнаёт ваш внешний IP:port (как любой сайт).");
    println("Код комнаты/приглашения одноразовый и является секретом: передавайте его защищённым каналом.");
    println("Сверяйте отпечаток ключа (8 байт) с собеседником по другому каналу.");
}

} // namespace hc

#ifndef HASHCHAT_NO_MAIN
int main(int argc, char** argv) {
    using namespace hc;
    ensure_console_cp();

    enum class Mode { Client, Relay } mode = Mode::Client;
    Options opt;
    const char* env_relay = std::getenv("HASHCHAT_RELAY");
    if (env_relay && *env_relay) opt.relay = env_relay;
    const char* env_socks = std::getenv("HASHCHAT_SOCKS5");
    if (env_socks && *env_socks) opt.socks5 = env_socks;
    bool mode_explicit = false;

    std::vector<std::string> args;
    for (int i = 1; i < argc; ++i) args.emplace_back(argv[i]);

    auto need_value = [&](size_t& i, const std::string& name, std::string& out) -> bool {
        const std::string& a = args[i];
        const std::string prefix = name + "=";
        if (a.rfind(prefix, 0) == 0) {
            out = a.substr(prefix.size());
            return true;
        }
        if (i + 1 >= args.size()) {
            std::fprintf(stderr, "Ошибка: для %s нужно значение\n", name.c_str());
            return false;
        }
        out = args[++i];
        return true;
    };

    for (size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        if (a == "-h" || a == "--help") {
            print_help();
            return 0;
        }
        if (a == "-V" || a == "--version") {
            println(VERSION_STRING);
            return 0;
        }
        if (a == "relay" || a == "server") {
            if (mode_explicit) {
                std::fprintf(stderr, "Ошибка: лишний аргумент «%s»\n", a.c_str());
                return 2;
            }
            mode = Mode::Relay;
            mode_explicit = true;
        } else if (a == "client" || a == "menu") {
            if (mode_explicit) {
                std::fprintf(stderr, "Ошибка: лишний аргумент «%s»\n", a.c_str());
                return 2;
            }
            mode = Mode::Client;
            mode_explicit = true;
        } else if (a == "--plain") {
            opt.plain = true;
        } else if (a == "--tui") {
            opt.tui = true;
        } else if (a == "--p2p") {
            opt.p2p = true;
        } else if (a == "--no-stun") {
            opt.no_stun = true;
        } else if (a == "--stun" || a.rfind("--stun=", 0) == 0) {
            if (!need_value(i, "--stun", opt.stun)) return 2;
        } else if (a == "--socks5" || a.rfind("--socks5=", 0) == 0) {
            if (!need_value(i, "--socks5", opt.socks5)) return 2;
        } else if (a == "--tor") {
            opt.socks5 = "127.0.0.1:9050";
        } else if (a == "--relay" || a.rfind("--relay=", 0) == 0) {
            if (!need_value(i, "--relay", opt.relay)) return 2;
            opt.relay_set = true;
        } else if (a == "--listen" || a.rfind("--listen=", 0) == 0) {
            if (!need_value(i, "--listen", opt.listen)) return 2;
        } else {
            std::fprintf(stderr, "Ошибка: неизвестный аргумент «%s» (см. --help)\n", a.c_str());
            return 2;
        }
    }

    try {
        if (mode == Mode::Relay) {
            Relay r = start_relay(opt.listen);
            println(fmt("hashchat relay слушает %s (ожидание клиентов; Ctrl+C — остановить)", r.addr.c_str()));
            for (;;) Sleep(1000);
        }
        if (opt.relay.empty()) opt.relay = DEFAULT_RELAY_ADDR;
        if (opt.plain && opt.tui) {
            std::fprintf(stderr, "Ошибка: --plain и --tui взаимоисключающие\n");
            return 2;
        }
        if (!opt.socks5.empty() && opt.p2p) {
            std::fprintf(stderr, "Ошибка: --p2p несовместим с --socks5/--tor: UDP-трафик P2P идёт напрямую и раскрывает IP. "
                                 "Используйте релей через Tor.\n");
            return 2;
        }
        print_startup_art();
        if (opt.p2p) return run_p2p(opt);
        return run_menu(opt);
    } catch (const std::exception& e) {
        std::fprintf(stderr, "Ошибка: %s\n", e.what());
        return 1;
    }
}
#endif
