#include <iostream>
#include <cstdlib>
#include <string>

#include "models.hpp"
#include "security.hpp"
#include "database.hpp"
#include "route_finder.hpp"


using namespace std;
using namespace router;


static string env_or(const char* key, const string& def = "") {
    const char* v = getenv(key);
    return v ? string(v) : def;
}

static Criterion parse_criterion(const string& s) {
    if (s == "cost") return Criterion::Cost;
    if (s == "time") return Criterion::Time;
    return Criterion::Distance;
}


int main(int argc, char** argv) {
    try {
        const string conn = env_or(
            "RCR_DB_CONN",
            "host=db port=5432 dbname=rcr user=app "
            "password=" + env_or("RCR_DB_PASSWORD") + " sslmode=prefer");
        Database db(conn);

        const string login = env_or("RCR_LOGIN", "operator1");
        const string pass  = env_or("RCR_PASSWORD", "");


        if (!security::is_valid_login(login)) {
            cerr << "Некорректный логин\n";
            return 2;
        }

        auto user = db.find_user(login);
        if (!user || !security::verify_password(pass, *user)) {
            db.write_audit(login, "login_failed", "");
            cerr << "Неверный логин или пароль\n";
            return 3;
        }
        db.write_audit(login, "login_ok", "role=" + user->role);
        cout << "Вход выполнен. Роль: " << user->role << "\n";


        const string from_code = (argc > 1) ? argv[1] : env_or("RCR_FROM", "");
        const string to_code   = (argc > 2) ? argv[2] : env_or("RCR_TO", "");
        const Criterion criterion   =
            parse_criterion((argc > 3) ? argv[3] : env_or("RCR_CRIT", "distance"));

        if (!security::is_valid_station_code(from_code) ||
            !security::is_valid_station_code(to_code)) {
            cerr << "Некорректный код станции\n";
            return 4;
        }

        auto from_id = db.station_id_by_code(from_code);
        auto to_id   = db.station_id_by_code(to_code);
        if (!from_id || !to_id) {
            cerr << "Станция не найдена в справочнике\n";
            return 5;
        }

        auto stations = db.load_stations();
        auto edges    = db.load_edges();
        RouteFinder finder(stations, edges);


        const HazardClass hazard = HazardClass::General;
        Route route = finder.find(*from_id, *to_id, criterion, hazard);

        if (!route.found) {
            cout << "Маршрут не найден (с учётом ограничений по опасности)\n";
            db.write_audit(login, "route_not_found",
                           from_code + "->" + to_code);
            return 0;
        }

        cout << "Маршрут найден, станций: " << route.station_ids.size() << "\n";
        cout << "  Расстояние: " << route.total_distance_km << " км\n";
        cout << "  Стоимость:  " << route.total_cost_rub   << " руб\n";
        cout << "  Время:      " << route.total_time_hours << " ч\n";

        db.write_audit(login, "route_built",
                       from_code + "->" + to_code);
        return 0;

    } catch (const exception& ex) {
        cerr << "Внутренняя ошибка\n";
        clog << "exception: " << ex.what() << "\n";
        return 1;
    }
}
