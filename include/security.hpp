#pragma once
#include <string>
#include "models.hpp"

using namespace std;
namespace router::security {


constexpr int kPbkdf2Iterations = 200000;
constexpr int kSaltLenBytes = 16;
constexpr int kHashLenBytes = 32;


string generate_salt();

string hash_password(const string& password, const string& salt_hex);

bool verify_password(const string& password, const User& user);

bool constant_time_equals(const string& a, const string& b);

string generate_session_token();

bool is_valid_station_code(const string& code);

bool is_valid_login(const string& login);

bool is_valid_password(const string& password);

bool is_valid_positive_number(double value, double max_allowed);

bool has_no_control_chars(const string& s);

}
