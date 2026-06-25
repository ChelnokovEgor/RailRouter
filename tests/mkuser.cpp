#include "security.hpp"
#include <iostream>

using namespace std;
using namespace router;

int main(int argc, char** argv) {
    if (argc != 4) {
        cerr << "Использование: mkuser <login> <role> <password>\n";
        return 1;
    }
    const string login = argv[1];
    const string role  = argv[2];
    const string pass  = argv[3];

    if (!security::is_valid_login(login)) {
        cerr << "Некорректный логин\n";
        return 2;
    }
    if (role != "admin" && role != "operator" && role != "client") {
        cerr << "Роль должна быть admin|operator|client\n";
        return 3;
    }

    const string salt = security::generate_salt();
    const string hash = security::hash_password(pass, salt);

    cout << "INSERT INTO users(login, role, salt_hex, hash_hex) VALUES ('"
              << login << "', '" << role << "', '"
              << salt  << "', '" << hash << "');\n";
    return 0;
}
