// Тесты hashChat (C++20, MSVC). Собираются и запускаются через test.cmd.
// Включают hashchat.cpp целиком без main, поэтому видят все внутренние функции.
#define HASHCHAT_NO_MAIN
#include "../hashchat.cpp"

#include <chrono>

using namespace hc;

static int g_pass = 0, g_fail = 0;

#define CHECK(cond)                                                                   \
    do {                                                                              \
        if (cond) {                                                                   \
            ++g_pass;                                                                 \
        } else {                                                                      \
            ++g_fail;                                                                 \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);               \
            std::fflush(stdout);                                                      \
        }                                                                             \
    } while (0)

template <class E, class F>
static bool throws_any(F&& f) {
    try {
        f();
    } catch (const E&) {
        return true;
    } catch (...) {
        return false;
    }
    return false;
}

template <class F>
static bool throws_crypto(F&& f, CryptoErrorKind kind) {
    try {
        f();
    } catch (const CryptoError& e) {
        return e.kind == kind;
    } catch (...) {
        return false;
    }
    return false;
}

static Bytes unhex(std::string_view s) {
    auto val = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    Bytes out;
    if (s.size() % 2 != 0) return out;
    for (size_t i = 0; i + 1 < s.size(); i += 2) {
        int a = val(s[i]), b = val(s[i + 1]);
        if (a < 0 || b < 0) return {};
        out.push_back((u8)((a << 4) | b));
    }
    return out;
}

static bool contains_ci(const std::string& hay, const std::string& needle) {
    return hay.find(needle) != std::string::npos;
}

// ===========================================================================
// Криптография: известные ответы (RFC 7748, RFC 7693)
// ===========================================================================

static void test_known_answers() {
    // RFC 7748, раздел 6.1: X25519 (Alice/Bob).
    Bytes a_priv = unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    Bytes a_pub_expected = unhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    Bytes b_priv = unhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    Bytes b_pub_expected = unhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    Bytes shared_expected = unhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    CHECK(a_priv.size() == 32 && a_pub_expected.size() == 32 && b_priv.size() == 32 && shared_expected.size() == 32);
    if (a_priv.size() == 32 && b_priv.size() == 32) {
        u8 a_pub[32], b_pub[32], s1[32], s2[32];
        crypto_x25519_public_key(a_pub, a_priv.data());
        crypto_x25519_public_key(b_pub, b_priv.data());
        crypto_x25519(s1, a_priv.data(), b_pub);
        crypto_x25519(s2, b_priv.data(), a_pub);
        CHECK(Bytes(a_pub, a_pub + 32) == a_pub_expected);
        CHECK(Bytes(b_pub, b_pub + 32) == b_pub_expected);
        CHECK(Bytes(s1, s1 + 32) == shared_expected);
        CHECK(Bytes(s1, s1 + 32) == Bytes(s2, s2 + 32));
    }

    // RFC 7693, приложение: BLAKE2b-256("abc").
    Bytes abc = unhex("bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319");
    Arr<HASH_LEN> h = blake2b_256((const u8*)"abc", 3);
    CHECK(Bytes(h.begin(), h.end()) == abc);

    // XChaCha20-Poly1305: раундтрип и проверка тега (ключ/нонс/данные не из стандарта — просто фиксация поведения).
    Arr<KEY_LEN> key{};
    for (size_t i = 0; i < key.size(); ++i) key[i] = (u8)i;
    Arr<NONCE_LEN> nonce{};
    for (size_t i = 0; i < nonce.size(); ++i) nonce[i] = (u8)(0xA0 + i);
    const char* msg = "Ladies and Gentlemen of the class of '99";
    Bytes ct(std::strlen(msg));
    u8 tag[16];
    crypto_aead_lock(ct.data(), tag, key.data(), nonce.data(), (const u8*)"aad", 3, (const u8*)msg, ct.size());
    Bytes pt(ct.size());
    CHECK(crypto_aead_unlock(pt.data(), tag, key.data(), nonce.data(), (const u8*)"aad", 3, ct.data(), ct.size()) == 0);
    CHECK(std::string(pt.begin(), pt.end()) == msg);
    tag[0] ^= 1;
    CHECK(crypto_aead_unlock(pt.data(), tag, key.data(), nonce.data(), (const u8*)"aad", 3, ct.data(), ct.size()) != 0);
}

// ===========================================================================
// Рукопожатие и транспорт
// ===========================================================================

struct HsPair {
    std::optional<TransportKeys> host, guest;
};

static HsPair make_pair(const Arr<PSK_LEN>& psk) {
    Handshake h(Role::Host, psk), g(Role::Guest, psk);
    Bytes hc = h.on_peer_hello(g.hello().data(), HELLO_LEN);
    Bytes gc = g.on_peer_hello(h.hello().data(), HELLO_LEN);
    h.on_peer_confirm(gc.data(), gc.size());
    g.on_peer_confirm(hc.data(), hc.size());
    return HsPair{h.take_keys(), g.take_keys()};
}

static const char* kHello = "привет";
static const size_t kHelloLen = 12; // "привет" в UTF-8

static void test_handshake() {
    Arr<PSK_LEN> psk{};
    fill_random(psk.data(), psk.size());
    Handshake h(Role::Host, psk), g(Role::Guest, psk);
    CHECK(h.hello().size() == HELLO_LEN && h.hello()[0] == PROTOCOL_VERSION && h.hello()[1] == 0);
    Bytes hc = h.on_peer_hello(g.hello().data(), HELLO_LEN);
    Bytes gc = g.on_peer_hello(h.hello().data(), HELLO_LEN);
    CHECK(hc.size() == 1 + CONFIRM_LEN && hc[0] == REC_CONFIRM);
    CHECK(gc.size() == 1 + CONFIRM_LEN && gc[0] == REC_CONFIRM);
    CHECK(hc != gc);
    h.on_peer_confirm(gc.data(), gc.size());
    g.on_peer_confirm(hc.data(), hc.size());
    auto hk = h.take_keys();
    auto gk = g.take_keys();
    CHECK(hk.has_value() && gk.has_value());
    if (!hk || !gk) return;
    CHECK(hk->transcript() == gk->transcript());
    CHECK(hk->send.key != gk->send.key);
    CHECK(hk->send.key == gk->recv.key);

    // Host -> Guest
    Bytes f = hk->seal(KIND_TEXT, (const u8*)kHello, kHelloLen);
    auto [k1, d1] = gk->open(f.data(), f.size());
    CHECK(k1 == KIND_TEXT && d1 == kHello);
    // Guest -> Host
    Bytes f2 = gk->seal(KIND_NICK, (const u8*)"гость", 10);
    auto [k2, d2] = hk->open(f2.data(), f2.size());
    CHECK(k2 == KIND_NICK && d2 == "гость");

    // Повтор записи отвергается.
    CHECK(throws_crypto([&] { gk->open(f.data(), f.size()); }, CryptoErrorKind::Decrypt));
    // Подмена байта отвергается.
    Bytes bad = hk->seal(KIND_TEXT, (const u8*)"x", 1);
    bad[bad.size() / 2] ^= 1;
    CHECK(throws_crypto([&] { gk->open(bad.data(), bad.size()); }, CryptoErrorKind::Decrypt));
    // Пропуск записи (счётчик не совпал) отвергается.
    Bytes skip = hk->seal(KIND_TEXT, (const u8*)"y", 1);
    CHECK(throws_crypto([&] { gk->open(skip.data(), skip.size()); }, CryptoErrorKind::Decrypt));
    // После ошибки канал рассинхронизирован: корректная запись со следующим
    // номером не принимается (защита от вставки/удаления записей).
    Bytes next = hk->seal(KIND_TEXT, (const u8*)"z", 1);
    CHECK(throws_crypto([&] { gk->open(next.data(), next.size()); }, CryptoErrorKind::Decrypt));
}

static void test_handshake_failures() {
    Arr<PSK_LEN> a{}, b{};
    fill_random(a.data(), a.size());
    fill_random(b.data(), b.size());
    CHECK(a != b);

    // Разные PSK: обе стороны получают несовпадение подтверждения.
    {
        Handshake h(Role::Host, a), g(Role::Guest, b);
        Bytes hc = h.on_peer_hello(g.hello().data(), HELLO_LEN);
        Bytes gc = g.on_peer_hello(h.hello().data(), HELLO_LEN);
        CHECK(throws_crypto([&] { h.on_peer_confirm(gc.data(), gc.size()); }, CryptoErrorKind::KeyMismatch));
        CHECK(throws_crypto([&] { g.on_peer_confirm(hc.data(), hc.size()); }, CryptoErrorKind::KeyMismatch));
        CHECK(!h.take_keys().has_value());
        CHECK(!g.take_keys().has_value());
    }
    // Подмена CONFIRM отвергается.
    {
        Handshake h(Role::Host, a), g(Role::Guest, a);
        Bytes hc = h.on_peer_hello(g.hello().data(), HELLO_LEN);
        Bytes gc = g.on_peer_hello(h.hello().data(), HELLO_LEN);
        gc[1] ^= 0x80;
        CHECK(throws_crypto([&] { h.on_peer_confirm(gc.data(), gc.size()); }, CryptoErrorKind::KeyMismatch));
        g.on_peer_confirm(hc.data(), hc.size());
        CHECK(g.take_keys().has_value());
        CHECK(!h.take_keys().has_value());
    }
    // Слабый открытый ключ (все нули) отвергается.
    {
        Handshake h(Role::Host, a);
        u8 weak[HELLO_LEN] = {0};
        weak[0] = PROTOCOL_VERSION;
        CHECK(throws_crypto([&] { h.on_peer_hello(weak, HELLO_LEN); }, CryptoErrorKind::WeakKey));
    }
    // Несовместимая версия и мусорные флаги.
    {
        Handshake h(Role::Host, a);
        u8 v[HELLO_LEN] = {0};
        v[0] = PROTOCOL_VERSION + 1;
        CHECK(throws_crypto([&] { h.on_peer_hello(v, HELLO_LEN); }, CryptoErrorKind::Version));
    }
    {
        Handshake h(Role::Host, a);
        u8 v[HELLO_LEN] = {0};
        v[0] = PROTOCOL_VERSION;
        v[1] = 1;
        CHECK(throws_crypto([&] { h.on_peer_hello(v, HELLO_LEN); }, CryptoErrorKind::Protocol));
    }
    {
        Handshake h(Role::Host, a);
        u8 v[HELLO_LEN] = {0};
        CHECK(throws_crypto([&] { h.on_peer_hello(v, HELLO_LEN - 1); }, CryptoErrorKind::Protocol));
    }
    // CONFIRM до HELLO не принимается.
    {
        Handshake h(Role::Host, a);
        Bytes fake(1 + CONFIRM_LEN, 0);
        fake[0] = REC_CONFIRM;
        CHECK(throws_crypto([&] { h.on_peer_confirm(fake.data(), fake.size()); }, CryptoErrorKind::Protocol));
    }
    // Ключи недоступны до подтверждения.
    {
        Handshake h(Role::Host, a), g(Role::Guest, a);
        h.on_peer_hello(g.hello().data(), HELLO_LEN);
        CHECK(!h.take_keys().has_value());
    }
}

static void test_padding_and_limits() {
    Arr<PSK_LEN> psk{};
    fill_random(psk.data(), psk.size());
    HsPair p = make_pair(psk);
    CHECK(p.host && p.guest);
    if (!p.host || !p.guest) return;
    const size_t lens[] = {0, 1, 2, 62, 63, 64, 65, 100, 127, 128, 1000, 16000};
    for (size_t len : lens) {
        std::string data(len, 'a');
        Bytes f = p.host->seal(KIND_TEXT, (const u8*)data.data(), data.size());
        const size_t raw = 1 + len;
        const size_t padded = (raw + PAD_BLOCK - 1) / PAD_BLOCK * PAD_BLOCK;
        CHECK(f.size() == 1 + 2 + padded + AEAD_TAG_LEN);
        CHECK(f[0] == REC_DATA);
        auto [kind, out] = p.guest->open(f.data(), f.size());
        CHECK(kind == KIND_TEXT && out == data);
    }
    CHECK(throws_crypto([&] { p.host->seal(KIND_TEXT, (const u8*)"a", MAX_PLAINTEXT + 1); }, CryptoErrorKind::TooLong));
    // Обрезанный кадр, лишний тип, пустые данные.
    Bytes good = p.host->seal(KIND_TEXT, (const u8*)"abc", 3);
    CHECK(throws_crypto([&] { p.guest->open(good.data(), good.size() - 1); }, CryptoErrorKind::Protocol));
    CHECK(throws_crypto([&] { p.guest->open(good.data(), 5); }, CryptoErrorKind::Protocol));
    Bytes wrong_type = good;
    wrong_type[0] = 0x21;
    CHECK(throws_crypto([&] { p.guest->open(wrong_type.data(), wrong_type.size()); }, CryptoErrorKind::Protocol));
}

// ===========================================================================
// Код комнаты
// ===========================================================================

static void test_code() {
    Arr<ROOM_ID_LEN> rid{};
    for (size_t i = 0; i < rid.size(); ++i) rid[i] = (u8)(i * 7 + 1);
    Arr<PSK_LEN> psk{};
    for (size_t i = 0; i < psk.size(); ++i) psk[i] = (u8)(0xF0 + (i % 16)); // даёт '-' и '_' в base64url

    RoomCode c("10.0.0.5:47474", rid, psk);
    std::string enc = c.encode();
    CHECK(enc.rfind("hc1.", 0) == 0);
    CHECK(enc.find('-') != std::string::npos);
    CHECK(enc.find('_') != std::string::npos);
    CHECK(enc.find('.', 4) != std::string::npos);

    RoomCode d = RoomCode::decode(enc);
    CHECK(d.relay == "10.0.0.5:47474" && d.room_id == rid && d.psk == psk);

    // Пробелы/переносы и лишние точки-разделители допускаются.
    std::string spaced = " \t" + enc.substr(0, 10) + "\r\n" + enc.substr(10) + "  ";
    RoomCode d2 = RoomCode::decode(spaced);
    CHECK(d2.relay == "10.0.0.5:47474" && d2.room_id == rid && d2.psk == psk);

    std::string nodots = "hc1.";
    for (size_t i = 4; i < enc.size(); ++i)
        if (enc[i] != '.') nodots.push_back(enc[i]);
    RoomCode d3 = RoomCode::decode(nodots);
    CHECK(d3.psk == psk);

    // Ошибки декодирования.
#define EXPECT_CODE_ERROR(expr)                                                                         \
    do {                                                                                                \
        bool thrown_ = false;                                                                           \
        try {                                                                                           \
            RoomCode x_ = RoomCode::decode(expr);                                                       \
            (void)x_;                                                                                   \
        } catch (const CodeError&) {                                                                    \
            thrown_ = true;                                                                             \
        }                                                                                               \
        if (thrown_) {                                                                                  \
            ++g_pass;                                                                                   \
        } else {                                                                                        \
            ++g_fail;                                                                                   \
            std::printf("FAIL %s:%d: no CodeError for %s\n", __FILE__, __LINE__, #expr);                \
        }                                                                                               \
    } while (0)
    EXPECT_CODE_ERROR("");
    EXPECT_CODE_ERROR(std::string("hc2.") + enc.substr(4));
    EXPECT_CODE_ERROR("hc1.!!!!");
    EXPECT_CODE_ERROR(enc.substr(0, enc.size() / 2));
    EXPECT_CODE_ERROR(enc + "AAAA");
#undef EXPECT_CODE_ERROR

    // Другой релей — тот же ключ и id.
    RoomCode c2("relay.example.org:47474", rid, psk);
    RoomCode d4 = RoomCode::decode(c2.encode());
    CHECK(d4.relay == "relay.example.org:47474" && d4.psk == psk);

    // Код с родным для кода релея кириллическим доменом (UTF-8 в relay-поле).
    RoomCode c3("релей.пример:47474", rid, psk);
    RoomCode d5 = RoomCode::decode(c3.encode());
    CHECK(d5.relay == "релей.пример:47474" && d5.psk == psk);

    // base64url: известные значения без паддинга.
    Bytes raw = {'M', 'a', 'n'};
    CHECK(base64url_encode(raw.data(), raw.size()) == "TWFu");
    Bytes raw2 = {0xFB, 0xFF, 0xFE};
    CHECK(base64url_encode(raw2.data(), raw2.size()) == "-__-");
    Bytes dec;
    CHECK(base64url_decode("TWFu", dec) && dec == raw);
    CHECK(base64url_decode("-__-", dec) && dec == raw2);
    CHECK(!base64url_decode("A", dec));   // длина 1 по модулю 4 невозможна
    CHECK(!base64url_decode("AB", dec));  // ненулевые хвостовые биты
    CHECK(!base64url_decode("A+AA", dec)); // '+' не из алфавита base64url
}

// ===========================================================================
// Текст, ширина, переносы
// ===========================================================================

static void test_text() {
    const std::string repl = "\xEF\xBF\xBD";

    // Управляющие символы и ANSI-последовательности -> U+FFFD.
    CHECK(sanitize("ok\x1b[31mred\x07", 100, true) == "ok" + repl + "[31mred" + repl);
    CHECK(sanitize("a\tb", 100, true) == "a b");
    CHECK(sanitize("a\nb", 100, false) == "a b");
    CHECK(sanitize("a\nb", 100, true) == "a\nb");
    CHECK(sanitize("a\rb", 100, true) == "a" + repl + "b");
    CHECK(sanitize("x\xE2\x80\xAEy", 100, true) == "x" + repl + "y"); // RLO U+202E
    CHECK(sanitize("абвгд", 3, true) == "абв");
    CHECK(sanitize("abcdef", 100, true) == "abcdef");

    // Строгая проверка UTF-8.
    CHECK(valid_utf8("привет"));
    CHECK(!valid_utf8("\xFF"));
    CHECK(!valid_utf8("\xC0\x80"));         // overlong
    CHECK(!valid_utf8("\xED\xA0\x80"));     // суррогат
    CHECK(!valid_utf8("\xE2\x82"));         // обрезано
    CHECK(valid_utf8("😀"));                 // 4-байтный

    // Ник.
    std::string err;
    auto n1 = validate_nick("  Иван  ", err);
    CHECK(n1 && *n1 == "Иван");
    auto n2 = validate_nick("\t bob \r", err);
    CHECK(n2 && *n2 == "bob");
    CHECK(!validate_nick("   ", err).has_value());
    CHECK(!validate_nick(std::string(25, 'a'), err).has_value());
    CHECK(validate_nick(std::string(24, 'a'), err).has_value());
    CHECK(!validate_nick("a\x1b" "b", err).has_value());
    CHECK(!validate_nick("a\xFF", err).has_value());
    CHECK(!validate_nick("имя\xE2\x80\xAE", err).has_value()); // bidi
    CHECK(!validate_nick("строка\nник", err).has_value());
    // 24 кириллических символа — это 48 байт, но 24 символа: допустимо.
    CHECK(validate_nick(std::string(24 * 2, 'x'), err).has_value() == false); // 48 латинских — уже много

    // Ограничение длины сообщения по символам, а не по байтам.
    std::string long_ru;
    for (int i = 0; i < 2100; ++i) long_ru += "я";
    std::string clamped = clamp_message(long_ru);
    CHECK(utf8_codepoints(clamped).size() == MAX_MESSAGE_CHARS);

    // Ширина.
    CHECK(display_width("привет") == 6);
    CHECK(display_width("漢字") == 4);
    CHECK(display_width("e\xCC\x81") == 1); // e + combining acute
    CHECK(display_width("") == 0);
    CHECK(display_width("😀") == 2);

    // Переносы.
    {
        auto lines = wrap_lines("hello world this is a test", 20, "A: ", "   ");
        CHECK(lines.size() == 2);
        CHECK(lines[0] == "A: hello world this");
        CHECK(lines[1] == "   is a test");
    }
    {
        auto lines = wrap_lines("hello world foo", 10, "Nick: ", "      ");
        CHECK(lines.size() == 5);
        CHECK(lines[0] == "Nick: hell");
        CHECK(lines[1] == "      o");
        CHECK(lines[2] == "      worl");
        CHECK(lines[3] == "      d");
        CHECK(lines[4] == "      foo");
    }
    {
        auto lines = wrap_lines("первые строки\nвторой абзац", 40, "", "");
        CHECK(lines.size() == 2);
        CHECK(lines[0] == "первые строки");
        CHECK(lines[1] == "второй абзац");
    }
    {
        auto lines = wrap_lines("", 20, "P: ", "   ");
        CHECK(lines.size() == 1 && lines[0] == "P: ");
    }
    {
        auto lines = wrap_lines("a\n\nb", 20, "", "");
        CHECK(lines.size() == 3 && lines[0] == "a" && lines[1] == "" && lines[2] == "b");
    }
    {
        // Слово шире строки режется по символам; кириллица не рвётся посреди байтов.
        auto lines = wrap_lines("абвгдежзик", 8, "", "");
        CHECK(lines.size() == 2);
        CHECK(lines[0] == "абвгдежз");
        CHECK(lines[1] == "ик");
        CHECK(valid_utf8(lines[0]) && valid_utf8(lines[1]));
    }
    CHECK(truncate_display("абвгд", 3) == "абв");
    CHECK(truncate_display("漢字漢", 5) == "漢字");
    CHECK(truncate_display("hello", 5) == "hello");
    CHECK(truncate_display("hello", 2) == "he");
}

// ===========================================================================
// Релей и сессия целиком (loopback)
// ===========================================================================

static bool handshake_pair(Joined& a, Joined& b, Role ra, Role rb, const Arr<PSK_LEN>& psk, TransportKeys& ka,
                           TransportKeys& kb) {
    std::exception_ptr ea, eb;
    std::thread ta([&] {
        try {
            ka = handshake(a.conn, ra, psk);
        } catch (...) {
            ea = std::current_exception();
        }
    });
    std::thread tb([&] {
        try {
            kb = handshake(b.conn, rb, psk);
        } catch (...) {
            eb = std::current_exception();
        }
    });
    ta.join();
    tb.join();
    return !ea && !eb;
}

static void test_relay_e2e() {
    Relay r = start_relay("127.0.0.1:0");
    CHECK(r.addr.rfind("127.0.0.1:", 0) == 0);

    Arr<ROOM_ID_LEN> rid{};
    Arr<PSK_LEN> psk{};
    fill_random(rid.data(), rid.size());
    fill_random(psk.data(), psk.size());

    Joined host = join_room(r.addr, rid);
    CHECK(host.role == Role::Host);

    Joined guest = join_room(r.addr, rid);
    CHECK(guest.role == Role::Guest);
    wait_for_peer(host.conn);  // PEER_JOINED уже в очереди
    wait_for_peer(guest.conn); // PEER_JOINED пришёл сразу после OK

    // Третий лишний получает room_full, комната при этом не ломается.
    {
        bool rejected_full = false;
        try {
            Joined third = join_room(r.addr, rid);
        } catch (const Error& e) {
            rejected_full = std::string(e.what()).find("уже занята") != std::string::npos;
        }
        CHECK(rejected_full);
    }

    TransportKeys hk, gk;
    CHECK(handshake_pair(host, guest, Role::Host, Role::Guest, psk, hk, gk));
    CHECK(hk.transcript() == gk.transcript());
    const std::string fp_h = format_fingerprint(hk.transcript());
    const std::string fp_g = format_fingerprint(gk.transcript());
    CHECK(fp_h == fp_g);
    CHECK(fp_h.size() == 19 && fp_h[4] == '-' && fp_h[9] == '-' && fp_h[14] == '-');

    CipherState hs, hr, gs, gr;
    const Arr<HASH_LEN> haad = hk.transcript();
    const Arr<HASH_LEN> gaad = gk.transcript();
    hk.split(hs, hr);
    gk.split(gs, gr);
    SessionSender h_send(host.conn, std::move(hs), haad);
    SessionReceiver h_recv(host.conn, std::move(hr), haad);
    SessionSender g_send(guest.conn, std::move(gs), gaad);
    SessionReceiver g_recv(guest.conn, std::move(gr), gaad);

    h_send.send_nick("Алиса");
    g_send.send_nick("Боб");
    Incoming i1 = g_recv.recv();
    CHECK(i1.kind == Incoming::Kind::Nick && i1.value == "Алиса");
    CHECK(g_recv.peer_nick == "Алиса");
    Incoming i2 = h_recv.recv();
    CHECK(i2.kind == Incoming::Kind::Nick && i2.value == "Боб");

    h_send.send_text("привет из хоста");
    g_send.send_text("ответ гостя");
    Incoming m1 = g_recv.recv();
    CHECK(m1.kind == Incoming::Kind::Text && m1.value == "привет из хоста");
    Incoming m2 = h_recv.recv();
    CHECK(m2.kind == Incoming::Kind::Text && m2.value == "ответ гостя");

    // Гость выходит — хост получает PEER_LEFT, комната удаляется.
    guest.conn.close();
    Incoming left = h_recv.recv();
    CHECK(left.kind == Incoming::Kind::PeerLeft);

    // Комната одноразовая: после ухода участников тот же room_id — новая комната (роль Host).
    bool host_again = false;
    for (int attempt = 0; attempt < 40 && !host_again; ++attempt) {
        try {
            Joined again = join_room(r.addr, rid);
            if (again.role == Role::Host) {
                host_again = true;
                again.conn.close();
            } else {
                again.conn.close();
            }
        } catch (const std::exception&) {
            Sleep(25);
        }
    }
    CHECK(host_again);
    host.conn.close();
}

static void test_relay_wrong_psk() {
    Relay r = start_relay("127.0.0.1:0");
    Arr<ROOM_ID_LEN> rid{};
    fill_random(rid.data(), rid.size());
    Arr<PSK_LEN> psk_a{}, psk_b{};
    fill_random(psk_a.data(), psk_a.size());
    fill_random(psk_b.data(), psk_b.size());
    CHECK(psk_a != psk_b);

    Joined host = join_room(r.addr, rid);
    Joined guest = join_room(r.addr, rid);
    wait_for_peer(host.conn);
    wait_for_peer(guest.conn);

    std::string e1, e2;
    std::thread t1([&] {
        try {
            auto k = handshake(host.conn, Role::Host, psk_a);
            (void)k;
        } catch (const std::exception& e) {
            e1 = e.what();
        }
    });
    std::thread t2([&] {
        try {
            auto k = handshake(guest.conn, Role::Guest, psk_b);
            (void)k;
        } catch (const std::exception& e) {
            e2 = e.what();
        }
    });
    t1.join();
    t2.join();
    CHECK(e1.find("проверка ключа не пройдена") != std::string::npos);
    CHECK(e2.find("проверка ключа не пройдена") != std::string::npos);
    host.conn.close();
    guest.conn.close();
}

static void test_relay_protocol_errors() {
    Relay r = start_relay("127.0.0.1:0");

    // Первый кадр — не CTRL_JOIN: релей отвечает CTRL_ERROR и закрывает соединение.
    {
        RelayConn c(connect_tcp(r.addr, 5000));
        c.read_timeout(5000);
        Bytes bad{CTRL_PEER_LEFT};
        c.write(bad);
        auto resp = c.read();
        CHECK(resp && resp->size() >= 1 && (*resp)[0] == CTRL_ERROR);
        auto eof = c.read();
        CHECK(!eof.has_value());
    }
    // CTRL_JOIN неверной длины.
    {
        RelayConn c(connect_tcp(r.addr, 5000));
        c.read_timeout(5000);
        Bytes bad{CTRL_JOIN, 1, 2, 3};
        c.write(bad);
        auto resp = c.read();
        CHECK(resp && resp->size() >= 1 && (*resp)[0] == CTRL_ERROR);
    }
    // Управляющий кадр после входа: релей не пересылает его, а закрывает соединение и комнату.
    {
        Arr<ROOM_ID_LEN> rid{};
        fill_random(rid.data(), rid.size());
        Joined host = join_room(r.addr, rid);
        host.conn.read_timeout(5000);
        host.conn.write(Bytes{CTRL_OK, 0});
        auto f = host.conn.read();
        CHECK(!f.has_value());
        Joined again = join_room(r.addr, rid);
        CHECK(again.role == Role::Host);
        again.conn.close();
    }
    // Кадр нулевой/слишком большой длины: соединение закрывается.
    {
        RelayConn c(connect_tcp(r.addr, 5000));
        c.read_timeout(5000);
        u8 hdr[4] = {0, 0, 0, 0};
        send_all(c.s, hdr, 4, "test");
        auto resp = c.read();
        CHECK(!resp.has_value());
    }
    {
        RelayConn c(connect_tcp(r.addr, 5000));
        c.read_timeout(5000);
        u8 hdr[4] = {0x7f, 0xff, 0xff, 0xff};
        send_all(c.s, hdr, 4, "test");
        auto resp = c.read();
        CHECK(!resp.has_value());
    }
}

// Прозрачный прокси, записывающий весь проходящий трафик (наблюдатель между
// клиентом и релеем). Клиенты подключаются к адресу прокси.
struct LoggingProxy {
    SOCKET ls = INVALID_SOCKET;
    unsigned port = 0;
    std::mutex m;
    Bytes captured;

    void pump(SOCKET from, SOCKET to) {
        char buf[4096];
        for (;;) {
            int n = recv(from, buf, sizeof(buf), 0);
            if (n <= 0) break;
            {
                std::lock_guard<std::mutex> lk(m);
                captured.insert(captured.end(), buf, buf + n);
            }
            try {
                send_all(to, (const u8*)buf, (size_t)n, "proxy");
            } catch (...) {
                break;
            }
        }
        shutdown(to, SD_SEND);
    }

    void start(std::shared_ptr<LoggingProxy> self, const std::string& target_addr) {
        ensure_winsock();
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a.sin_port = 0;
        if (bind(s, (sockaddr*)&a, sizeof(a)) != 0) fail("proxy bind");
        int alen = sizeof(a);
        getsockname(s, (sockaddr*)&a, &alen);
        port = ntohs(a.sin_port);
        if (::listen(s, 16) != 0) fail("proxy listen");
        ls = s;
        std::thread([self, target_addr] {
            for (;;) {
                SOCKET c = accept(self->ls, nullptr, nullptr);
                if (c == INVALID_SOCKET) return;
                SOCKET up = INVALID_SOCKET;
                try {
                    up = connect_tcp(target_addr, 5000);
                } catch (...) {
                    closesocket(c);
                    continue;
                }
                int one = 1;
                setsockopt(c, IPPROTO_TCP, TCP_NODELAY, (const char*)&one, sizeof(one));
                setsockopt(up, IPPROTO_TCP, TCP_NODELAY, (const char*)&one, sizeof(one));
                std::thread([self, c, up] {
                    std::thread t1([self, c, up] { self->pump(c, up); });
                    self->pump(up, c);
                    t1.join();
                    closesocket(c);
                    closesocket(up);
                }).detach();
            }
        }).detach();
    }

    std::string capture_string() {
        std::lock_guard<std::mutex> lk(m);
        return std::string(captured.begin(), captured.end());
    }
};

static void test_observer_capture_contains_no_plaintext() {
    Relay relay = start_relay("127.0.0.1:0");
    auto proxy = std::make_shared<LoggingProxy>();
    proxy->start(proxy, relay.addr);
    const std::string proxy_addr = fmt("127.0.0.1:%u", proxy->port);

    Arr<ROOM_ID_LEN> rid{};
    Arr<PSK_LEN> psk{};
    fill_random(rid.data(), rid.size());
    fill_random(psk.data(), psk.size());

    Joined host = join_room(proxy_addr, rid);
    Joined guest = join_room(proxy_addr, rid);
    CHECK(host.role == Role::Host && guest.role == Role::Guest);
    wait_for_peer(host.conn);
    wait_for_peer(guest.conn);

    TransportKeys hk, gk;
    CHECK(handshake_pair(host, guest, Role::Host, Role::Guest, psk, hk, gk));

    CipherState hs, hr, gs, gr;
    const Arr<HASH_LEN> haad = hk.transcript();
    const Arr<HASH_LEN> gaad = gk.transcript();
    hk.split(hs, hr);
    gk.split(gs, gr);
    SessionSender h_send(host.conn, std::move(hs), haad);
    SessionReceiver h_recv(host.conn, std::move(hr), haad);
    SessionSender g_send(guest.conn, std::move(gs), gaad);
    SessionReceiver g_recv(guest.conn, std::move(gr), gaad);

    const std::string secret_nick_h = "Алиса-Секрет-91";
    const std::string secret_nick_g = "Боб-Секрет-92";
    const std::string marker1 = "СЕКРЕТ-МАРКЕР-ПЕРВЫЙ-777";
    const std::string marker2 = "secret-marker-second-888";
    h_send.send_nick(secret_nick_h);
    g_send.send_nick(secret_nick_g);
    CHECK(g_recv.recv().value == secret_nick_h);
    CHECK(h_recv.recv().value == secret_nick_g);
    h_send.send_text(marker1);
    g_send.send_text(marker2);
    CHECK(g_recv.recv().value == marker1);
    CHECK(h_recv.recv().value == marker2);
    // Короткий обмен тоже: заголовок и ник.
    Sleep(150);
    const std::string cap = proxy->capture_string();
    CHECK(cap.size() > 200);
    CHECK(!contains_ci(cap, marker1));
    CHECK(!contains_ci(cap, marker2));
    CHECK(!contains_ci(cap, secret_nick_h));
    CHECK(!contains_ci(cap, secret_nick_g));
    CHECK(!contains_ci(cap, "СЕКРЕТ"));
    CHECK(!contains_ci(cap, "secret-marker"));
    // В перехваченном трафике нет даже кода комнаты/PSK в открытом виде.
    CHECK(!contains_ci(cap, "hc1."));
    // Полезная нагрузка REC_DATA (0x20) как отдельный кадр в трафике есть.
    bool saw_data_frame = false;
    size_t off = 0;
    while (off + 4 <= cap.size()) {
        size_t len = ((size_t)(u8)cap[off] << 24) | ((size_t)(u8)cap[off + 1] << 16) | ((size_t)(u8)cap[off + 2] << 8) |
                     (size_t)(u8)cap[off + 3];
        if (len == 0 || len > MAX_FRAME_LEN || off + 4 + len > cap.size()) break;
        if ((u8)cap[off + 4] == REC_DATA) saw_data_frame = true;
        off += 4 + len;
    }
    CHECK(saw_data_frame);

    guest.conn.close();
    host.conn.close();
}

// ===========================================================================
// Прямой P2P: коды, STUN, пробивка и надёжный поток поверх UDP (loopback)
// ===========================================================================

static P2PCandidate make_p2p_cand(u8 a, u8 b, u8 c, u8 d, uint16_t port) {
    P2PCandidate out;
    out.ip = {a, b, c, d};
    out.port = port;
    return out;
}

static void test_p2p_codes() {
    Arr<ROOM_ID_LEN> rid{};
    Arr<PSK_LEN> psk{};
    fill_random(rid.data(), rid.size());
    fill_random(psk.data(), psk.size());
    std::vector<P2PCandidate> cands = {make_p2p_cand(127, 0, 0, 1, 12345), make_p2p_cand(203, 0, 113, 9, 54321)};

    const std::string inv = encode_p2p_invite(cands, rid, psk);
    CHECK(inv.rfind("hp1.", 0) == 0);
    CHECK(inv.find(' ') == std::string::npos);
    for (size_t i = 4; i < inv.size(); ++i) {
        const char c = inv[i];
        CHECK((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' ||
              c == '.');
    }
    std::vector<P2PCandidate> got;
    Arr<ROOM_ID_LEN> got_rid{};
    Arr<PSK_LEN> got_psk{};
    decode_p2p_code("  " + inv + "  ", "hp1.", true, got, got_rid, &got_psk);
    CHECK(got == cands);
    CHECK(got_rid == rid);
    CHECK(got_psk == psk);

    const std::string rep = encode_p2p_reply(cands, rid);
    CHECK(rep.rfind("hp2.", 0) == 0);
    std::vector<P2PCandidate> rgot;
    Arr<ROOM_ID_LEN> rrid{};
    decode_p2p_code(rep, "hp2.", false, rgot, rrid, nullptr);
    CHECK(rgot == cands && rrid == rid);

    CHECK(throws_any<CodeError>([&] { decode_p2p_code(inv, "hp2.", false, rgot, rrid, nullptr); }));
    CHECK(throws_any<CodeError>([&] { decode_p2p_code(rep, "hp1.", true, rgot, rrid, &got_psk); }));
    CHECK(throws_any<CodeError>([&] { decode_p2p_code("это не код", "hp1.", true, rgot, rrid, &got_psk); }));
    CHECK(throws_any<CodeError>([&] {
        std::vector<P2PCandidate> none;
        encode_p2p_invite(none, rid, psk);
    }));
}

static void test_stun_and_candidates() {
    ensure_winsock();
    Arr<12> tid{};
    for (size_t i = 0; i < tid.size(); ++i) tid[i] = (u8)(i + 1);

    // Синтетический ответ с MAPPED-ADDRESS (0x0001) — запасной путь парсера.
    {
        u8 pkt[32]{};
        pkt[0] = 0x01;
        pkt[1] = 0x01;
        pkt[2] = 0x00;
        pkt[3] = 12;
        pkt[4] = 0x21;
        pkt[5] = 0x12;
        pkt[6] = 0xA4;
        pkt[7] = 0x42;
        std::memcpy(pkt + 8, tid.data(), 12);
        pkt[20] = 0x00;
        pkt[21] = 0x01;
        pkt[22] = 0x00;
        pkt[23] = 0x08;
        pkt[24] = 0x00;
        pkt[25] = 0x01;
        pkt[26] = 0x0D;
        pkt[27] = 0x05; // 3333
        pkt[28] = 198;
        pkt[29] = 51;
        pkt[30] = 100;
        pkt[31] = 23;
        auto c = stun_parse_response(pkt, sizeof(pkt), tid);
        CHECK(c && c->port == 3333 && c->ip == (Arr<4>{198, 51, 100, 23}));
        Arr<12> bad_tid = tid;
        bad_tid[0] ^= 1;
        CHECK(!stun_parse_response(pkt, sizeof(pkt), bad_tid));
        CHECK(!stun_parse_response(pkt, 10, tid));
    }

    // Настоящий UDP-сокет + локальный фальшивый STUN-сервер с XOR-MAPPED-ADDRESS.
    SOCKET srv = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(srv != INVALID_SOCKET);
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(srv, (sockaddr*)&sa, sizeof(sa)) == 0);
    int slen = sizeof(sa);
    getsockname(srv, (sockaddr*)&sa, &slen);
    const std::string stun_addr = fmt("127.0.0.1:%u", (unsigned)ntohs(sa.sin_port));

    std::atomic<bool> stop{false};
    std::atomic<int> replied{0};
    std::thread server([&] {
        while (!stop) {
            fd_set rd;
            FD_ZERO(&rd);
            FD_SET(srv, &rd);
            timeval tv{0, 50000};
            if (select(0, &rd, nullptr, nullptr, &tv) <= 0) continue;
            u8 req[128];
            sockaddr_in from{};
            int flen = sizeof(from);
            const int n = recvfrom(srv, (char*)req, sizeof(req), 0, (sockaddr*)&from, &flen);
            if (n < 20 || req[0] != 0 || req[1] != 1) continue;
            u8 resp[32]{};
            resp[0] = 0x01;
            resp[1] = 0x01;
            resp[2] = 0x00;
            resp[3] = 12;
            resp[4] = 0x21;
            resp[5] = 0x12;
            resp[6] = 0xA4;
            resp[7] = 0x42;
            std::memcpy(resp + 8, req + 8, 12);
            resp[20] = 0x00;
            resp[21] = 0x20; // XOR-MAPPED-ADDRESS
            resp[22] = 0x00;
            resp[23] = 0x08;
            resp[24] = 0x00;
            resp[25] = 0x01;
            const uint16_t xport = (uint16_t)(54321 ^ 0x2112);
            resp[26] = (u8)(xport >> 8);
            resp[27] = (u8)xport;
            resp[28] = (u8)(203 ^ 0x21);
            resp[29] = (u8)(0 ^ 0x12);
            resp[30] = (u8)(113 ^ 0xA4);
            resp[31] = (u8)(7 ^ 0x42);
            sendto(srv, (const char*)resp, sizeof(resp), 0, (sockaddr*)&from, flen);
            ++replied;
        }
    });

    SOCKET cli = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(cli != INVALID_SOCKET);
    sockaddr_in ca{};
    ca.sin_family = AF_INET;
    ca.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ca.sin_port = 0;
    CHECK(bind(cli, (sockaddr*)&ca, sizeof(ca)) == 0);
    int calen = sizeof(ca);
    getsockname(cli, (sockaddr*)&ca, &calen);
    const uint16_t cli_port = ntohs(ca.sin_port);

    auto mapped = stun_query(cli, stun_addr, 1500);
    CHECK(mapped && mapped->port == 54321 && mapped->ip == (Arr<4>{203, 0, 113, 7}));
    auto cs = gather_p2p_candidates(cli, cli_port, {stun_addr});
    CHECK(cs.public_found);
    bool has_pub = false, has_lo = false;
    for (const auto& c : cs.list) {
        if (c.port == 54321 && c.ip == (Arr<4>{203, 0, 113, 7})) has_pub = true;
        if (c.port == cli_port && c.ip == (Arr<4>{127, 0, 0, 1})) has_lo = true;
    }
    CHECK(has_pub && has_lo);
    CHECK(replied.load() >= 2);

    stop = true;
    server.join();
    closesocket(cli);
    closesocket(srv);
}

static void test_p2p_punch_and_stream() {
    Arr<ROOM_ID_LEN> rid{};
    Arr<PSK_LEN> psk{};
    fill_random(rid.data(), rid.size());
    fill_random(psk.data(), psk.size());

    uint16_t p1 = 0, p2 = 0;
    SOCKET s1 = open_udp_v4(p1);
    SOCKET s2 = open_udp_v4(p2);
    const std::vector<P2PCandidate> c1 = {make_p2p_cand(127, 0, 0, 1, p1)};
    const std::vector<P2PCandidate> c2 = {make_p2p_cand(127, 0, 0, 1, p2)};

    std::optional<sockaddr_in> a1, a2;
    std::thread t1([&] { a1 = p2p_punch(s1, rid, c2, 4000); });
    std::thread t2([&] { a2 = p2p_punch(s2, rid, c1, 4000); });
    t1.join();
    t2.join();
    CHECK(a1 && a2);
    if (!a1 || !a2) {
        closesocket(s1);
        closesocket(s2);
        return;
    }
    CHECK(ntohs(a1->sin_port) == p2);
    CHECK(ntohs(a2->sin_port) == p1);

    // Punch не срабатывает при чужом room_id.
    {
        uint16_t p3 = 0;
        SOCKET s3 = open_udp_v4(p3);
        Arr<ROOM_ID_LEN> other = rid;
        other[0] ^= 1;
        auto miss = p2p_punch(s3, other, c2, 500);
        CHECK(!miss);
        closesocket(s3);
    }

    P2PConn h(s1, *a1, rid);
    P2PConn g(s2, *a2, rid);
    TransportKeys hk, gk;
    std::string e1, e2;
    std::thread th([&] {
        try {
            hk = handshake(h, Role::Host, psk);
        } catch (const std::exception& e) {
            e1 = e.what();
        }
    });
    std::thread tg([&] {
        try {
            gk = handshake(g, Role::Guest, psk);
        } catch (const std::exception& e) {
            e2 = e.what();
        }
    });
    th.join();
    tg.join();
    CHECK(e1.empty() && e2.empty());
    if (!e1.empty() || !e2.empty()) {
        std::printf("note: p2p handshake: host=%s guest=%s\n", e1.c_str(), e2.c_str());
        h.close();
        g.close();
        return;
    }
    CHECK(hk.transcript() == gk.transcript());

    CipherState hs, hr, gs, gr;
    const Arr<HASH_LEN> haad = hk.transcript();
    const Arr<HASH_LEN> gaad = gk.transcript();
    hk.split(hs, hr);
    gk.split(gs, gr);
    SessionSender h_send(h, std::move(hs), haad);
    SessionReceiver h_recv(h, std::move(hr), haad);
    SessionSender g_send(g, std::move(gs), gaad);
    SessionReceiver g_recv(g, std::move(gr), gaad);

    h_send.send_nick("Алиса-P2P");
    g_send.send_nick("Боб-P2P");
    CHECK(g_recv.recv().value == "Алиса-P2P");
    CHECK(h_recv.recv().value == "Боб-P2P");

    // Сообщение на пределе MAX_MESSAGE_CHARS (2000 байт) пересекает границу
    // P2P_MAX_SEG и проверяет сборку потока из нескольких сегментов.
    std::string big = "P2P-BIG-START|";
    while (big.size() < 2000 - 12) big += "0123456789abcdefghijklmnopqrstuvwxyz";
    big.resize(2000 - 12, 'Z');
    big += "|P2P-BIG-END";
    CHECK(big.size() == 2000 && big.size() > P2P_MAX_SEG);
    h_send.send_text(big);
    Incoming big_in = g_recv.recv();
    CHECK(big_in.kind == Incoming::Kind::Text);
    CHECK(big_in.value == big);

    g_send.send_text("короткий ответ");
    CHECK(h_recv.recv().value == "короткий ответ");

    // Чистое закрытие: BYE доходит, приёмник видит PeerLeft.
    g.close();
    Incoming left = h_recv.recv();
    CHECK(left.kind == Incoming::Kind::PeerLeft);
    h.close();
}

// ===========================================================================
// Запуск настоящего hashchat.exe: конвейеры (--plain) и ConPTY (--tui)
// ===========================================================================

static std::string g_exe;

static bool load_exe() {
    char buf[4096];
    DWORD n = GetEnvironmentVariableA("HASHCHAT_EXE", buf, sizeof(buf));
    if (n == 0 || n >= sizeof(buf)) return false;
    g_exe = buf;
    return GetFileAttributesA(g_exe.c_str()) != INVALID_FILE_ATTRIBUTES;
}

static std::string exe_cmd(const std::string& args) { return "\"" + g_exe + "\" " + args; }

// Общая часть для дочерних процессов: буфер вывода, запись во вход, ожидание.
struct ProcBase {
    PROCESS_INFORMATION pi{};
    HANDLE in_w = nullptr;
    HANDLE out_r = nullptr;
    std::mutex m;
    std::string buf;
    std::thread reader;
    bool started = false;

    void start_reader() {
        reader = std::thread([this] {
            char tmp[4096];
            DWORD n = 0;
            while (ReadFile(out_r, tmp, sizeof(tmp), &n, nullptr) && n > 0) {
                std::lock_guard<std::mutex> lk(m);
                buf.append(tmp, n);
            }
        });
    }
    void write(const std::string& s) {
        size_t off = 0;
        while (off < s.size() && in_w) {
            DWORD w = 0;
            if (!WriteFile(in_w, s.data() + off, (DWORD)(s.size() - off), &w, nullptr) || w == 0) break;
            off += w;
        }
    }
    bool read_until(const std::string& needle, size_t from, size_t* pos_out, DWORD timeout_ms = 15000) {
        const ULONGLONG deadline = GetTickCount64() + timeout_ms;
        for (;;) {
            {
                std::lock_guard<std::mutex> lk(m);
                size_t p = buf.find(needle, from);
                if (p != std::string::npos) {
                    if (pos_out) *pos_out = p;
                    return true;
                }
            }
            if (GetTickCount64() >= deadline) return false;
            Sleep(10);
        }
    }
    std::string snapshot() {
        std::lock_guard<std::mutex> lk(m);
        return buf;
    }
    bool wait_exit(DWORD timeout_ms, DWORD* code_out = nullptr) {
        if (WaitForSingleObject(pi.hProcess, timeout_ms) != WAIT_OBJECT_0) return false;
        DWORD code = 0;
        GetExitCodeProcess(pi.hProcess, &code);
        if (code_out) *code_out = code;
        return true;
    }
    void close_stdin() {
        if (in_w) {
            CloseHandle(in_w);
            in_w = nullptr;
        }
    }
    void base_destroy() {
        if (!started) return;
        if (WaitForSingleObject(pi.hProcess, 0) != WAIT_OBJECT_0) {
            TerminateProcess(pi.hProcess, 99);
            WaitForSingleObject(pi.hProcess, 3000);
        }
        close_stdin();
        if (reader.joinable()) reader.join();
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        if (out_r) {
            CloseHandle(out_r);
            out_r = nullptr;
        }
        started = false;
    }
};

// Дочерний процесс с перенаправленными stdin/stdout (конвейер).
struct PipeProc : ProcBase {
    bool start(const std::string& cmdline) {
        SECURITY_ATTRIBUTES sa{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
        HANDLE in_r = nullptr, out_w = nullptr;
        if (!CreatePipe(&in_r, &in_w, &sa, 0)) return false;
        if (!CreatePipe(&out_r, &out_w, &sa, 0)) {
            CloseHandle(in_r);
            CloseHandle(in_w);
            in_w = nullptr;
            return false;
        }
        SetHandleInformation(in_w, HANDLE_FLAG_INHERIT, 0);
        SetHandleInformation(out_r, HANDLE_FLAG_INHERIT, 0);
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = in_r;
        si.hStdOutput = out_w;
        si.hStdError = out_w;
        std::wstring w(cmdline.begin(), cmdline.end());
        std::vector<wchar_t> cmd(w.begin(), w.end());
        cmd.push_back(0);
        BOOL ok = CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
        CloseHandle(in_r);
        CloseHandle(out_w);
        if (!ok) {
            CloseHandle(in_w);
            CloseHandle(out_r);
            in_w = nullptr;
            out_r = nullptr;
            return false;
        }
        started = true;
        start_reader();
        return true;
    }
    ~PipeProc() { base_destroy(); }
};

// Дочерний процесс в псевдоконсоли ConPTY (полноэкранный TUI).
struct PtyProc : ProcBase {
    HPCON hpc = nullptr;

    bool start(const std::string& cmdline, short cols, short rows) {
        HANDLE in_r = nullptr, out_w = nullptr;
        if (!CreatePipe(&in_r, &in_w, nullptr, 0)) return false;
        if (!CreatePipe(&out_r, &out_w, nullptr, 0)) {
            CloseHandle(in_r);
            CloseHandle(in_w);
            in_w = nullptr;
            return false;
        }
        COORD size{cols, rows};
        HRESULT hr = CreatePseudoConsole(size, in_r, out_w, 0, &hpc);
        if (FAILED(hr)) {
            hpc = nullptr;
            CloseHandle(in_r);
            CloseHandle(out_w);
            CloseHandle(in_w);
            CloseHandle(out_r);
            in_w = nullptr;
            out_r = nullptr;
            return false;
        }
        SIZE_T attr_size = 0;
        InitializeProcThreadAttributeList(nullptr, 1, 0, &attr_size);
        std::vector<char> attrs(attr_size);
        LPPROC_THREAD_ATTRIBUTE_LIST al = (LPPROC_THREAD_ATTRIBUTE_LIST)attrs.data();
        bool attr_ok = InitializeProcThreadAttributeList(al, 1, 0, &attr_size) &&
                       UpdateProcThreadAttribute(al, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, hpc, sizeof(hpc), nullptr, nullptr);
        BOOL ok = FALSE;
        if (attr_ok) {
            STARTUPINFOEXW si{};
            si.StartupInfo.cb = sizeof(STARTUPINFOEXW);
            // Явно помечаем std-хэндлы невалидными: иначе, если у родителя они
            // перенаправлены, потомок может унаследовать их вместо псевдоконсоли.
            si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            si.StartupInfo.hStdInput = INVALID_HANDLE_VALUE;
            si.StartupInfo.hStdOutput = INVALID_HANDLE_VALUE;
            si.StartupInfo.hStdError = INVALID_HANDLE_VALUE;
            si.lpAttributeList = al;
            std::wstring w(cmdline.begin(), cmdline.end());
            std::vector<wchar_t> cmd(w.begin(), w.end());
            cmd.push_back(0);
            ok = CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE, EXTENDED_STARTUPINFO_PRESENT, nullptr,
                                nullptr, &si.StartupInfo, &pi);
            DeleteProcThreadAttributeList(al);
        }
        CloseHandle(in_r);
        CloseHandle(out_w);
        if (!ok) {
            ClosePseudoConsole(hpc);
            hpc = nullptr;
            CloseHandle(in_w);
            CloseHandle(out_r);
            in_w = nullptr;
            out_r = nullptr;
            return false;
        }
        started = true;
        start_reader();
        return true;
    }

    ~PtyProc() {
        if (!started) return;
        if (WaitForSingleObject(pi.hProcess, 3000) != WAIT_OBJECT_0) {
            TerminateProcess(pi.hProcess, 99);
            WaitForSingleObject(pi.hProcess, 3000);
        }
        if (hpc) {
            ClosePseudoConsole(hpc);
            hpc = nullptr;
        }
        base_destroy();
    }
};

static std::string extract_code_prefix(const std::string& out, const char* prefix, size_t from) {
    size_t cpos = out.find(prefix, from);
    if (cpos == std::string::npos) return {};
    // Код состоит только из символов base64url и точек-разделителей; в выводе
    // ConPTY сразу после кода может идти ESC-последовательность или перевод строки.
    size_t cend = cpos;
    while (cend < out.size()) {
        const char c = out[cend];
        const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' ||
                        c == '.';
        if (!ok) break;
        ++cend;
    }
    return out.substr(cpos, cend - cpos);
}

static std::string extract_code(const std::string& out, size_t from) { return extract_code_prefix(out, "hc1.", from); }

// Меняет второй символ с конца последней группы кода: он всегда лежит внутри
// закодированного PSK, а хвостовые неиспользуемые биты base64url не трогаются.
static std::string tamper_psk_in_code(const std::string& code) {
    std::string c = code;
    if (c.size() < 6 || c.rfind("hc1.", 0) != 0) return c;
    const size_t idx = c.size() - 2;
    if (c[idx] == '.') return c;
    c[idx] = (c[idx] == 'A') ? 'B' : 'A';
    return c;
}

static void test_cli_plain_flow() {
    Relay relay = start_relay("127.0.0.1:0");
    PipeProc host, guest;
    CHECK(host.start(exe_cmd("--plain --relay " + relay.addr)));
    CHECK(guest.start(exe_cmd("--plain")));

    size_t pos = 0;
    CHECK(host.read_until("Выбор: ", 0, &pos));
    {
        const std::string startup = host.snapshot();
        CHECK(startup.find("| | | | __ _ ___| |__") != std::string::npos); // ASCII-логотип hashChat
        CHECK(startup.find("_--_") != std::string::npos);                 // ASCII-эмблема
    }
    host.write("1\n");
    CHECK(host.read_until("Ваш ник: ", pos, &pos));
    host.write("   \n"); // пустой ник — отказ
    CHECK(host.read_until("ник не может быть пустым", pos, &pos));
    host.write("  Хост-Один  \n");
    CHECK(host.read_until("Адрес релея [", pos, &pos));
    host.write("\n");
    CHECK(host.read_until("Ожидание собеседника", pos, &pos));
    std::string code = extract_code(host.snapshot(), 0);
    CHECK(code.rfind("hc1.", 0) == 0);

    size_t gpos = 0;
    CHECK(guest.read_until("Выбор: ", 0, &gpos));
    guest.write("2\n");
    CHECK(guest.read_until("Код комнаты: ", gpos, &gpos));
    guest.write("  " + code + "  \n"); // пробелы вокруг кода допускаются
    CHECK(guest.read_until("Ваш ник: ", gpos, &gpos));
    guest.write("Гость-Два\n");
    CHECK(guest.read_until("Собеседник: Хост-Один", gpos, &gpos));
    CHECK(host.read_until("Собеседник: Гость-Два", pos, &pos));

    host.write("привет от хоста\n");
    CHECK(guest.read_until("Хост-Один: привет от хоста", gpos, &gpos));
    guest.write("ответ от гостя\n");
    CHECK(host.read_until("Гость-Два: ответ от гостя", pos, &pos));
    // Многострочное сообщение и очистка управляющих символов на входе.
    host.write("строка1\x1b[31m\nстрока2\x07\n");
    // (stdout дочернего процесса в текстовом режиме CRT превращает '\n' в "\r\n",
    //  поэтому переводы строк в needles не включаем.)
    CHECK(guest.read_until("Хост-Один: строка1\xEF\xBF\xBD[31m", gpos, &gpos));
    CHECK(guest.read_until("Хост-Один: строка2\xEF\xBF\xBD", gpos, &gpos));

    // Гость выходит: /quit → снова меню → q → код выхода 0.
    guest.write("/quit\n");
    CHECK(guest.read_until("Выбор: ", gpos, &gpos));
    guest.write("q\n");
    DWORD gcode = 1;
    CHECK(guest.wait_exit(5000, &gcode));
    CHECK(gcode == 0);

    // Хост видит уход собеседника, затем выходит из чата и из меню.
    CHECK(host.read_until("Собеседник вышел", pos, &pos));
    host.write("\n");
    CHECK(host.read_until("Выбор: ", pos, &pos));
    host.write("q\n");
    DWORD hcode = 1;
    CHECK(host.wait_exit(5000, &hcode));
    CHECK(hcode == 0);
}

static void test_cli_errors_and_unused_code() {
    Relay relay = start_relay("127.0.0.1:0");
    PipeProc p;
    CHECK(p.start(exe_cmd("--plain --relay " + relay.addr)));
    size_t pos = 0;
    CHECK(p.read_until("Выбор: ", 0, &pos));
    p.write("9\n");
    CHECK(p.read_until("Неизвестный выбор", pos, &pos));
    p.write("2\n");
    CHECK(p.read_until("Код комнаты: ", pos, &pos));
    p.write("это не код\n");
    CHECK(p.read_until("код должен начинаться с «hc1.»", pos, &pos));
    CHECK(p.read_until("Выбор: ", pos, &pos));

    // Свежий код, по которому комната ещё не создана: гость получает роль Host
    // и сообщение, что комната не создана или закрыта.
    Arr<ROOM_ID_LEN> rid{};
    Arr<PSK_LEN> psk{};
    fill_random(rid.data(), rid.size());
    fill_random(psk.data(), psk.size());
    RoomCode fresh(relay.addr, rid, psk);
    const std::string fresh_code = fresh.encode();
    p.write("2\n");
    CHECK(p.read_until("Код комнаты: ", pos, &pos));
    p.write(fresh_code + "\n");
    CHECK(p.read_until("Ваш ник: ", pos, &pos));
    p.write("Тестер\n");
    CHECK(p.read_until("ещё не создана или уже закрыта", pos, &pos));
    CHECK(p.read_until("Выбор: ", pos, &pos));
    p.write("q\n");
    DWORD code = 1;
    CHECK(p.wait_exit(5000, &code));
    CHECK(code == 0);
}

static void test_local_host_detection() {
    CHECK(is_loopback_host("127.0.0.1"));
    CHECK(is_loopback_host("localhost"));
    CHECK(is_loopback_host("::1"));
    CHECK(is_local_host("127.0.0.1"));
    CHECK(is_local_host("localhost"));
    CHECK(!is_local_host("203.0.113.9"));
    CHECK(!is_local_host("no-such-host.invalid"));
    const auto local = local_ipv4_addresses();
    for (const auto& ip : local) CHECK(is_local_host(ip));
}

// Мини-сервер SOCKS5 (RFC 1928, CONNECT без аутентификации) для проверки
// проксированного доступа к релею без настоящего Tor.
struct FakeSocks5Proxy {
    SOCKET ls = INVALID_SOCKET;
    sockaddr_in addr{};
    std::thread acc;
    std::vector<std::thread> workers;
    std::mutex m;
    std::atomic<bool> stop{false};
    std::atomic<bool> reject{false};
    std::atomic<int> connections{0};
    std::string last_target;
    std::string last_error;

    bool start() {
        ensure_winsock();
        ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (ls == INVALID_SOCKET) return false;
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a.sin_port = 0;
        if (bind(ls, (sockaddr*)&a, sizeof(a)) != 0) {
            closesocket(ls);
            ls = INVALID_SOCKET;
            return false;
        }
        int alen = sizeof(a);
        getsockname(ls, (sockaddr*)&a, &alen);
        addr = a;
        if (listen(ls, 8) != 0) {
            closesocket(ls);
            ls = INVALID_SOCKET;
            return false;
        }
        acc = std::thread([this] {
            while (!stop) {
                fd_set rd;
                FD_ZERO(&rd);
                FD_SET(ls, &rd);
                timeval tv{0, 50000};
                int sr = select(0, &rd, nullptr, nullptr, &tv);
                if (stop) break;
                if (sr <= 0 || !FD_ISSET(ls, &rd)) continue;
                SOCKET c = accept(ls, nullptr, nullptr);
                if (c == INVALID_SOCKET) continue;
                DWORD tmo = 5000;
                setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tmo, sizeof(tmo));
                workers.emplace_back([this, c] { handle(c); });
            }
        });
        return true;
    }
    std::string endpoint() const { return fmt("127.0.0.1:%u", (unsigned)ntohs(addr.sin_port)); }
    ~FakeSocks5Proxy() {
        stop = true;
        if (ls != INVALID_SOCKET) {
            closesocket(ls);
            ls = INVALID_SOCKET;
        }
        if (acc.joinable()) acc.join();
        for (auto& w : workers)
            if (w.joinable()) w.join();
    }
    static bool read_n(SOCKET s, void* buf, size_t n) {
        u8* p = (u8*)buf;
        size_t got = 0;
        while (got < n) {
            int r = recv(s, (char*)p + got, (int)(n - got), 0);
            if (r <= 0) return false;
            got += (size_t)r;
        }
        return true;
    }
    static bool write_n(SOCKET s, const void* buf, size_t n) {
        const u8* p = (const u8*)buf;
        size_t sent = 0;
        while (sent < n) {
            int r = send(s, (const char*)p + sent, (int)(n - sent), 0);
            if (r <= 0) return false;
            sent += (size_t)r;
        }
        return true;
    }
    void handle(SOCKET c) {
        u8 head[2];
        if (!read_n(c, head, 2) || head[0] != 5 || head[1] == 0) {
            closesocket(c);
            return;
        }
        std::vector<u8> methods(head[1]);
        if (!read_n(c, methods.data(), methods.size())) {
            closesocket(c);
            return;
        }
        const u8 mrep[2] = {5, 0};
        if (!write_n(c, mrep, sizeof(mrep))) {
            closesocket(c);
            return;
        }
        u8 hdr[4];
        if (!read_n(c, hdr, 4) || hdr[0] != 5 || hdr[1] != 1) {
            closesocket(c);
            return;
        }
        std::string host;
        if (hdr[3] == 1) {
            u8 ip[4];
            if (!read_n(c, ip, 4)) {
                closesocket(c);
                return;
            }
            char b[INET_ADDRSTRLEN] = {0};
            inet_ntop(AF_INET, ip, b, sizeof(b));
            host = b;
        } else if (hdr[3] == 3) {
            u8 len = 0;
            if (!read_n(c, &len, 1)) {
                closesocket(c);
                return;
            }
            host.assign(len, '\0');
            if (len && !read_n(c, host.data(), len)) {
                closesocket(c);
                return;
            }
        } else if (hdr[3] == 4) {
            u8 ip[16];
            if (!read_n(c, ip, 16)) {
                closesocket(c);
                return;
            }
            char b[INET6_ADDRSTRLEN] = {0};
            inet_ntop(AF_INET6, ip, b, sizeof(b));
            host = std::string("[") + b + "]";
        } else {
            closesocket(c);
            return;
        }
        u8 pb[2];
        if (!read_n(c, pb, 2)) {
            closesocket(c);
            return;
        }
        const std::string target = fmt("%s:%u", host.c_str(), (unsigned)((pb[0] << 8) | pb[1]));
        ++connections;
        {
            std::lock_guard<std::mutex> lk(m);
            last_target = target;
        }
        if (reject) {
            const u8 rep[10] = {5, 5, 0, 1, 0, 0, 0, 0, 0, 0};
            write_n(c, rep, sizeof(rep));
            closesocket(c);
            return;
        }
        SOCKET up = INVALID_SOCKET;
        try {
            up = connect_tcp_endpoint(target, 5000, "цели");
        } catch (const std::exception& e) {
            std::lock_guard<std::mutex> lk(m);
            last_error = e.what();
            const u8 rep[10] = {5, 5, 0, 1, 0, 0, 0, 0, 0, 0};
            write_n(c, rep, sizeof(rep));
            closesocket(c);
            return;
        }
        const u8 okrep[10] = {5, 0, 0, 1, 0, 0, 0, 0, 0, 0};
        if (!write_n(c, okrep, sizeof(okrep))) {
            closesocket(up);
            closesocket(c);
            return;
        }
        u8 buf[4096];
        for (;;) {
            fd_set rd;
            FD_ZERO(&rd);
            FD_SET(c, &rd);
            FD_SET(up, &rd);
            timeval tv{0, 100000};
            int sr = select(0, &rd, nullptr, nullptr, &tv);
            if (sr < 0) break;
            if (sr == 0) continue;
            bool done = false;
            if (FD_ISSET(c, &rd)) {
                int r = recv(c, (char*)buf, sizeof(buf), 0);
                if (r <= 0 || !write_n(up, buf, (size_t)r)) done = true;
            }
            if (!done && FD_ISSET(up, &rd)) {
                int r = recv(up, (char*)buf, sizeof(buf), 0);
                if (r <= 0 || !write_n(c, buf, (size_t)r)) done = true;
            }
            if (done) break;
        }
        closesocket(c);
        closesocket(up);
    }
};

static void test_socks5_proxy() {
    Relay relay = start_relay("127.0.0.1:0");
    FakeSocks5Proxy proxy;
    CHECK(proxy.start());
    if (proxy.ls == INVALID_SOCKET) return;
    const std::string paddr = proxy.endpoint();

    // Недоступный прокси — ConnectError, а не падение.
    CHECK(throws_any<ConnectError>([&] { connect_tcp(relay.addr, 3000, "255.255.255.255:1"); }));

    Arr<ROOM_ID_LEN> rid{};
    Arr<PSK_LEN> psk{};
    fill_random(rid.data(), rid.size());
    fill_random(psk.data(), psk.size());
    auto host = std::make_unique<Joined>(join_room(relay.addr, rid, paddr));
    CHECK(host->role == Role::Host);
    auto guest = std::make_unique<Joined>(join_room(relay.addr, rid, paddr));
    CHECK(guest->role == Role::Guest);
    CHECK(proxy.connections.load() == 2);
    {
        std::lock_guard<std::mutex> lk(proxy.m);
        CHECK(proxy.last_target == relay.addr);
    }

    TransportKeys hk, gk;
    std::string e1, e2;
    std::thread th([&] {
        try {
            wait_for_peer(host->conn);
            hk = handshake(host->conn, Role::Host, psk);
        } catch (const std::exception& e) {
            e1 = e.what();
        }
    });
    std::thread tg([&] {
        try {
            wait_for_peer(guest->conn);
            gk = handshake(guest->conn, Role::Guest, psk);
        } catch (const std::exception& e) {
            e2 = e.what();
        }
    });
    th.join();
    tg.join();
    CHECK(e1.empty() && e2.empty());
    if (e1.empty() && e2.empty()) {
        CHECK(hk.transcript() == gk.transcript());
        CipherState hs, hr, gs, gr;
        hk.split(hs, hr);
        gk.split(gs, gr);
        SessionSender h_send(host->conn, std::move(hs), hk.transcript());
        SessionReceiver h_recv(host->conn, std::move(hr), hk.transcript());
        SessionSender g_send(guest->conn, std::move(gs), gk.transcript());
        SessionReceiver g_recv(guest->conn, std::move(gr), gk.transcript());
        h_send.send_nick("Хост-Прокси");
        g_send.send_nick("Гость-Прокси");
        CHECK(g_recv.recv().value == "Хост-Прокси");
        CHECK(h_recv.recv().value == "Гость-Прокси");
        h_send.send_text("через SOCKS5");
        CHECK(g_recv.recv().value == "через SOCKS5");
    }
    host->conn.close();
    guest->conn.close();
    host.reset();
    guest.reset();

    // Отказ CONNECT (rep=5) должен приводить к понятной ошибке.
    proxy.reject = true;
    std::string msg;
    try {
        connect_tcp(relay.addr, 3000, paddr);
    } catch (const ConnectError& e) {
        msg = e.what();
    }
    CHECK(msg.find("отклонил подключение") != std::string::npos);
    CHECK(proxy.connections.load() == 3);
}

// Недоступный внешний релей: встроенный релей поднимать нельзя (код содержал бы
// чужой адрес, и гость не смог бы подключиться).
static void test_cli_unreachable_remote_relay() {
    PipeProc p;
    CHECK(p.start(exe_cmd("--plain")));
    size_t pos = 0;
    CHECK(p.read_until("Выбор: ", 0, &pos));
    p.write("1\n");
    CHECK(p.read_until("Ваш ник: ", pos, &pos));
    p.write("Хост-Внеш\n");
    CHECK(p.read_until("Адрес релея [", pos, &pos));
    p.write("255.255.255.255:47474\n");
    CHECK(p.read_until("Релей по этому адресу недоступен", pos, &pos, 15000));
    const std::string snap = p.snapshot();
    CHECK(snap.find("запускаю встроенный релей") == std::string::npos);
    CHECK(snap.find("hc1.") == std::string::npos);
    // Причина отказа должна быть осмысленной, а не «код Winsock 0».
    CHECK(snap.find("код Winsock 0") == std::string::npos);
    CHECK(p.read_until("Выбор: ", pos, &pos));
    p.write("q\n");
    DWORD code = 1;
    CHECK(p.wait_exit(5000, &code));
    CHECK(code == 0);

    // С --socks5 недоступный прокси тоже не должен приводить к запуску встроенного релея.
    PipeProc ps;
    CHECK(ps.start(exe_cmd("--plain --socks5 255.255.255.255:1")));
    size_t spos = 0;
    CHECK(ps.read_until("Выбор: ", 0, &spos));
    ps.write("1\n");
    CHECK(ps.read_until("Ваш ник: ", spos, &spos));
    ps.write("Хост-Прокси\n");
    CHECK(ps.read_until("Адрес релея [", spos, &spos));
    ps.write("\n");
    CHECK(ps.read_until("SOCKS5-прокси", spos, &spos, 15000));
    CHECK(ps.read_until("встроенный релей не поднимается", spos, &spos, 15000));
    const std::string ssnap = ps.snapshot();
    CHECK(ssnap.find("запускаю встроенный релей") == std::string::npos);
    CHECK(ssnap.find("hc1.") == std::string::npos);
    CHECK(ps.read_until("Выбор: ", spos, &spos));
    ps.write("q\n");
    DWORD scode = 1;
    CHECK(ps.wait_exit(5000, &scode));
    CHECK(scode == 0);
}

static void test_cli_wrong_psk() {
    Relay relay = start_relay("127.0.0.1:0");
    PipeProc host, guest;
    CHECK(host.start(exe_cmd("--plain --relay " + relay.addr)));
    size_t pos = 0;
    CHECK(host.read_until("Выбор: ", 0, &pos));
    host.write("1\n");
    CHECK(host.read_until("Ваш ник: ", pos, &pos));
    host.write("Хост-ПСК\n");
    CHECK(host.read_until("Адрес релея [", pos, &pos));
    host.write("\n");
    CHECK(host.read_until("Ожидание собеседника", pos, &pos));
    std::string code = extract_code(host.snapshot(), 0);
    CHECK(code.rfind("hc1.", 0) == 0);
    std::string bad = tamper_psk_in_code(code);
    CHECK(bad != code && bad.rfind("hc1.", 0) == 0);

    CHECK(guest.start(exe_cmd("--plain")));
    size_t gpos = 0;
    CHECK(guest.read_until("Выбор: ", 0, &gpos));
    guest.write("2\n");
    CHECK(guest.read_until("Код комнаты: ", gpos, &gpos));
    guest.write(bad + "\n");
    CHECK(guest.read_until("Ваш ник: ", gpos, &gpos));
    guest.write("Гость-ПСК\n");
    CHECK(host.read_until("проверка ключа не пройдена", pos, &pos));
    CHECK(guest.read_until("проверка ключа не пройдена", gpos, &gpos));
    CHECK(host.read_until("Выбор: ", pos, &pos));
    CHECK(guest.read_until("Выбор: ", gpos, &gpos));
    // Закрываем stdin — оба процесса штатно выходят из меню по EOF.
    DWORD hcode = 1, gcode = 1;
    host.close_stdin();
    guest.close_stdin();
    CHECK(host.wait_exit(5000, &hcode));
    CHECK(guest.wait_exit(5000, &gcode));
    CHECK(hcode == 0 && gcode == 0);
}

// Сценарий «1» без заранее запущенного релея: хост поднимает встроенный релей,
// а гость подключается по адресу из кода (локальный IP машины).
static void test_cli_embedded_relay() {
    ensure_winsock();
    SOCKET tmp = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = 0;
    if (tmp == INVALID_SOCKET || bind(tmp, (sockaddr*)&a, sizeof(a)) != 0) {
        std::printf("note: не удалось занять порт для теста встроенного релея — пропуск\n");
        return;
    }
    int alen = sizeof(a);
    getsockname(tmp, (sockaddr*)&a, &alen);
    const unsigned port = ntohs(a.sin_port);
    closesocket(tmp);
    const std::string addr = fmt("127.0.0.1:%u", port);

    PipeProc host, guest;
    CHECK(host.start(exe_cmd("--plain --relay " + addr)));
    size_t pos = 0;
    CHECK(host.read_until("Выбор: ", 0, &pos));
    host.write("1\n");
    CHECK(host.read_until("Ваш ник: ", pos, &pos));
    host.write("Хост-Встр\n");
    CHECK(host.read_until("Адрес релея [", pos, &pos));
    host.write("\n");
    CHECK(host.read_until("запускаю встроенный релей", pos, &pos));
    CHECK(host.read_until("Ожидание собеседника", pos, &pos));
    std::string code = extract_code(host.snapshot(), 0);
    CHECK(code.rfind("hc1.", 0) == 0);
    const bool lan_code = code.find("127.0.0.1:") == std::string::npos;
    std::printf("note: код встроенного режима: %s\n", lan_code ? "с локальным IP" : "с 127.0.0.1 (локальный IP не найден)");

    CHECK(guest.start(exe_cmd("--plain")));
    size_t gpos = 0;
    CHECK(guest.read_until("Выбор: ", 0, &gpos));
    guest.write("2\n");
    CHECK(guest.read_until("Код комнаты: ", gpos, &gpos));
    guest.write(code + "\n");
    CHECK(guest.read_until("Ваш ник: ", gpos, &gpos));
    guest.write("Гость-Встр\n");
    if (!guest.read_until("Собеседник: Хост-Встр", gpos, &gpos)) {
        std::string s = guest.snapshot();
        std::printf("DEBUG guest tail:\n%s\n", s.substr(s.size() > 400 ? s.size() - 400 : 0).c_str());
        CHECK(false);
        return;
    }
    CHECK(true);
    CHECK(host.read_until("Собеседник: Гость-Встр", pos, &pos));
    host.write("встроенный-привет\n");
    CHECK(guest.read_until("Хост-Встр: встроенный-привет", gpos, &gpos));
    guest.write("/quit\n");
    CHECK(guest.read_until("Выбор: ", gpos, &gpos));
    guest.close_stdin();
    CHECK(host.read_until("Собеседник вышел", pos, &pos));
    host.write("\n");
    CHECK(host.read_until("Выбор: ", pos, &pos));
    host.close_stdin();
    DWORD hcode = 1, gcode = 1;
    CHECK(host.wait_exit(5000, &hcode));
    CHECK(guest.wait_exit(5000, &gcode));
    CHECK(hcode == 0 && gcode == 0);
}

// Прямой P2P-чат двумя процессами: --p2p --plain --no-stun, обмен кодами hp1/hp2.
static void test_cli_p2p_plain() {
    PipeProc host, guest;
    CHECK(host.start(exe_cmd("--plain --p2p --no-stun")));
    size_t pos = 0;
    CHECK(host.read_until("Выбор: ", 0, &pos));
    host.write("1\n");
    CHECK(host.read_until("Ваш ник: ", pos, &pos));
    host.write("Хост-П2П\n");
    CHECK(host.read_until("Код-ответ собеседника: ", pos, &pos));
    std::string invite = extract_code_prefix(host.snapshot(), "hp1.", 0);
    CHECK(invite.rfind("hp1.", 0) == 0);
    CHECK(invite.find("hp2.") == std::string::npos);

    CHECK(guest.start(exe_cmd("--plain --p2p --no-stun")));
    size_t gpos = 0;
    CHECK(guest.read_until("Выбор: ", 0, &gpos));
    guest.write("2\n");
    CHECK(guest.read_until("Код-приглашение: ", gpos, &gpos));
    guest.write(invite + "\n");
    CHECK(guest.read_until("Ваш ник: ", gpos, &gpos));
    guest.write("Гость-П2П\n");
    CHECK(guest.read_until("Код-ответ (передайте хосту", gpos, &gpos));
    std::string reply = extract_code_prefix(guest.snapshot(), "hp2.", 0);
    CHECK(reply.rfind("hp2.", 0) == 0);

    // Сначала мусор — хост должен сообщить об ошибке и переспросить, затем валидный код.
    host.write("мусор\n");
    CHECK(host.read_until("должен начинаться с «hp2.»", pos, &pos));
    CHECK(host.read_until("Код-ответ собеседника: ", pos, &pos));
    host.write(reply + "\n");

    if (!host.read_until("Собеседник: Гость-П2П", pos, &pos, 20000)) {
        std::string s = host.snapshot();
        std::printf("DEBUG host tail:\n%s\n", s.substr(s.size() > 800 ? s.size() - 800 : 0).c_str());
        CHECK(false);
        return;
    }
    if (!guest.read_until("Собеседник: Хост-П2П", gpos, &gpos, 20000)) {
        std::string s = guest.snapshot();
        std::printf("DEBUG guest tail:\n%s\n", s.substr(s.size() > 800 ? s.size() - 800 : 0).c_str());
        CHECK(false);
        return;
    }
    CHECK(host.snapshot().find("Канал: P2P ") != std::string::npos);

    host.write("p2p привет\n");
    CHECK(guest.read_until("Хост-П2П: p2p привет", gpos, &gpos));
    guest.write("p2p ответ\n");
    CHECK(host.read_until("Гость-П2П: p2p ответ", pos, &pos));

    // Гость выходит: /quit → подменю P2P → q → код выхода 0.
    guest.write("/quit\n");
    CHECK(guest.read_until("Выбор: ", gpos, &gpos));
    guest.write("q\n");
    DWORD gcode = 1;
    CHECK(guest.wait_exit(5000, &gcode));
    CHECK(gcode == 0);

    CHECK(host.read_until("Собеседник вышел", pos, &pos));
    host.write("\n");
    CHECK(host.read_until("Выбор: ", pos, &pos));
    host.write("q\n");
    DWORD hcode = 1;
    CHECK(host.wait_exit(5000, &hcode));
    CHECK(hcode == 0);
}

// Прямой P2P: ошибки ввода и переход из главного меню по пункту 3.
static void test_cli_p2p_errors() {
    PipeProc p;
    CHECK(p.start(exe_cmd("--plain --no-stun")));
    size_t pos = 0;
    CHECK(p.read_until("Выбор: ", 0, &pos));
    p.write("3\n");
    CHECK(p.read_until("Прямой P2P-чат", pos, &pos));
    CHECK(p.read_until("Выбор: ", pos, &pos));
    p.write("2\n");
    CHECK(p.read_until("Код-приглашение: ", pos, &pos));
    p.write("не код\n");
    CHECK(p.read_until("должен начинаться с «hp1.»", pos, &pos));
    CHECK(p.read_until("Выбор: ", pos, &pos));
    p.write("q\n");
    CHECK(p.read_until("1 — создать комнату", pos, &pos)); // вернулись в главное меню
    p.write("q\n");
    DWORD code = 1;
    CHECK(p.wait_exit(5000, &code));
    CHECK(code == 0);

    // P2P нельзя сочетать с --tor/--socks5: прямой UDP раскрывает IP.
    PipeProc tor_p2p;
    CHECK(tor_p2p.start(exe_cmd("--plain --p2p --tor")));
    DWORD tcode = 0;
    CHECK(tor_p2p.wait_exit(5000, &tcode));
    CHECK(tcode == 2);
    CHECK(tor_p2p.snapshot().find("несовместим") != std::string::npos);
}

static void test_tui_pty() {
    Relay relay = start_relay("127.0.0.1:0");
    PtyProc host, guest;
    if (!host.start(exe_cmd("--tui --relay " + relay.addr), 140, 35)) {
        std::printf("note: ConPTY недоступен — TUI-тест пропущен\n");
        return;
    }
    // ConPTY может заменять хвостовой пробел после приглашения на ESC-последовательность
    // перевода курсора, поэтому в TUI-проверках ищем приглашения без хвостового пробела.
    size_t pos = 0;
    CHECK(host.read_until("Выбор:", 0, &pos));
    host.write("1\r\n");
    CHECK(host.read_until("Ваш ник:", pos, &pos));
    host.write("Хост-Туй\r\n");
    CHECK(host.read_until("Адрес релея [", pos, &pos));
    host.write("\r\n");
    CHECK(host.read_until("Ожидание собеседника", pos, &pos));
    std::string code = extract_code(host.snapshot(), 0);
    CHECK(code.rfind("hc1.", 0) == 0);

    if (!guest.start(exe_cmd("--tui"), 140, 35)) {
        std::printf("note: ConPTY недоступен для второго клиента — TUI-тест пропущен\n");
        return;
    }
    size_t gpos = 0;
    CHECK(guest.read_until("Выбор:", 0, &gpos));
    guest.write("2\r\n");
    CHECK(guest.read_until("Код комнаты:", gpos, &gpos));
    guest.write(code + "\r\n");
    CHECK(guest.read_until("Ваш ник:", gpos, &gpos));
    guest.write("Гость-Туй\r\n");

    // Оба вошли в полноэкранный режим; в заголовке видны ники и отпечаток ключа.
    CHECK(host.read_until("собеседник: Гость-Туй", pos, &pos));
    CHECK(guest.read_until("собеседник: Хост-Туй", gpos, &gpos));
    CHECK(host.read_until("ключ:", pos, nullptr));
    CHECK(guest.read_until("ключ:", gpos, nullptr));
    // В TUI не должно быть видно служебных управляющих ESC-последовательностей
    //plain-режима; проверяем, что отрисована рамка ввода и системная запись.
    CHECK(guest.read_until("Обмен ключами завершён", 0, nullptr));

    host.write("привет-туй-маркер-1\r\n");
    CHECK(guest.read_until("Хост-Туй: привет-туй-маркер-1", gpos, &gpos));
    guest.write("ответ-гостя-туй-2\r\n");
    CHECK(host.read_until("Гость-Туй: ответ-гостя-туй-2", pos, &pos));

    // Редактирование строки: Backspace удаляет символ перед курсором.
    host.write("черновик\x08X\r\n");
    CHECK(guest.read_until("Хост-Туй: черновиX", gpos, &gpos));

    // Выход гостя командой /quit: TUI закрывается, возвращается меню.
    guest.write("/quit\r\n");
    CHECK(host.read_until("Собеседник вышел", pos, &pos));
    CHECK(guest.read_until("Выбор:", gpos, &gpos));
    guest.write("q\r\n");
    DWORD gcode = 1;
    CHECK(guest.wait_exit(5000, &gcode));
    CHECK(gcode == 0);

    // У хоста после ухода собеседника любая клавиша закрывает TUI → меню → q.
    host.write("x");
    CHECK(host.read_until("Выбор:", pos, &pos));
    host.write("q\r\n");
    DWORD hcode = 1;
    CHECK(host.wait_exit(5000, &hcode));
    CHECK(hcode == 0);
}

int main(int argc, char** argv) {
    ensure_console_cp();
    ensure_winsock();
    const std::string filter = argc > 1 ? argv[1] : "";
    if (!load_exe()) std::printf("note: HASHCHAT_EXE не задан — CLI/TUI-тесты пропущены\n");

#define RUN(fn)                                                                     \
    do {                                                                            \
        if (!filter.empty() && std::string(#fn).find(filter) == std::string::npos) \
            break;                                                                  \
        std::printf("[test] %s\n", #fn);                                            \
        std::fflush(stdout);                                                        \
        try {                                                                       \
            fn();                                                                   \
        } catch (const std::exception& e) {                                         \
            ++g_fail;                                                               \
            std::printf("FAIL %s: необработанное исключение: %s\n", #fn, e.what()); \
        }                                                                           \
        std::printf("       ... done (%d passed, %d failed)\n", g_pass, g_fail);    \
        std::fflush(stdout);                                                        \
    } while (0)

    RUN(test_known_answers);
    RUN(test_handshake);
    RUN(test_handshake_failures);
    RUN(test_padding_and_limits);
    RUN(test_code);
    RUN(test_text);
    RUN(test_relay_e2e);
    RUN(test_relay_wrong_psk);
    RUN(test_relay_protocol_errors);
    RUN(test_observer_capture_contains_no_plaintext);
    RUN(test_p2p_codes);
    RUN(test_stun_and_candidates);
    RUN(test_p2p_punch_and_stream);
    RUN(test_local_host_detection);
    RUN(test_socks5_proxy);
    if (!g_exe.empty()) {
        RUN(test_cli_plain_flow);
        RUN(test_cli_errors_and_unused_code);
        RUN(test_cli_unreachable_remote_relay);
        RUN(test_cli_wrong_psk);
        RUN(test_cli_embedded_relay);
        RUN(test_cli_p2p_plain);
        RUN(test_cli_p2p_errors);
        RUN(test_tui_pty);
    }

    std::printf("\n%d passed, %d failed\n", g_pass, g_fail);
    std::fflush(stdout);
    return g_fail == 0 ? 0 : 1;
}
