#include "security.hpp"

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>

#include <stdexcept>
#include <algorithm>
#include <cctype>
#include <cmath>

using namespace std;

namespace router::security {

namespace {

string to_hex(const unsigned char* data, size_t len) {
    static const char* digits = "0123456789abcdef";
    string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(digits[data[i] >> 4]);
        out.push_back(digits[data[i] & 0x0F]);
    }
    return out;
}

vector<unsigned char> from_hex(const string& hex) {
    if (hex.size() % 2 != 0)
        throw invalid_argument("hex длины не кратной двум");
    vector<unsigned char> out;
    out.reserve(hex.size() / 2);
    auto val = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        throw invalid_argument("недопустимый символ в hex");
    };
    for (size_t i = 0; i < hex.size(); i += 2)
        out.push_back(static_cast<unsigned char>((val(hex[i]) << 4) | val(hex[i + 1])));
    return out;
}

}

string generate_salt() {
    unsigned char buf[kSaltLenBytes];
    if (RAND_bytes(buf, sizeof(buf)) != 1)
        throw runtime_error("Не удалось получить случайную соль");
    return to_hex(buf, sizeof(buf));
}

string hash_password(const string& password, const string& salt_hex) {
    const auto salt = from_hex(salt_hex);
    unsigned char out[kHashLenBytes];

    if (PKCS5_PBKDF2_HMAC(
            password.data(), static_cast<int>(password.size()),
            salt.data(), static_cast<int>(salt.size()),
            kPbkdf2Iterations, EVP_sha256(),
            kHashLenBytes, out) != 1) {
        throw runtime_error("Ошибка PBKDF2");
    }
    return to_hex(out, sizeof(out));
}

bool constant_time_equals(const string& a, const string& b) {
    if (a.size() != b.size()) return false;
    return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

bool verify_password(const string& password, const User& user) {
    const string computed = hash_password(password, user.salt_hex);
    return constant_time_equals(computed, user.hash_hex);
}

string generate_session_token() {
    unsigned char buf[32];
    if (RAND_bytes(buf, sizeof(buf)) != 1)
        throw runtime_error("Не удалось сгенерировать токен");
    return to_hex(buf, sizeof(buf));
}


bool has_no_control_chars(const string& s) {
    return none_of(s.begin(), s.end(), [](unsigned char c) {
        return iscntrl(c);
    });
}

bool is_valid_station_code(const string& code) {
    if (code.size() < 2 || code.size() > 32) return false;
    return all_of(code.begin(), code.end(), [](unsigned char c) {
        return isalnum(c) || c == '-';
    });
}

bool is_valid_login(const string& login) {
    if (login.size() < 3 || login.size() > 32) return false;
    return all_of(login.begin(), login.end(), [](unsigned char c) {
        return isalnum(c) || c == '_';
    });
}

bool is_valid_password(const string& password) {
    if (password.size() < 6 || password.size() > 128) return false;
    return has_no_control_chars(password);
}

bool is_valid_positive_number(double value, double max_allowed) {
    return isfinite(value) && value > 0.0 && value <= max_allowed;
}

}
