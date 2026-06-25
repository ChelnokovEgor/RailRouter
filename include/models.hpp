#pragma once
#include <string>
#include <vector>
#include <cstdint>


using namespace std;
namespace router {

enum class HazardClass : int {
    General = 0,
    Flammable = 1,
    Toxic = 2,
    Explosive = 3 
};


struct Station {
    int64_t id{};
    string code;
    string name;
};


struct Edge {
    int64_t from_id{};
    int64_t to_id{};
    double distance_km{};
    double cost_rub{};
    double time_hours{};
    int max_hazard{};
    int64_t id{};

};


struct Cargo {
    int64_t id{};
    string name;
    HazardClass hazard{HazardClass::General};
};


enum class Criterion : int {
    Distance = 0,
    Cost = 1,
    Time = 2 
};


struct Route {
    vector<int64_t> station_ids;
    double total_distance_km{};
    double total_cost_rub{};
    double total_time_hours{};
    bool found{false};
};


struct User {
    int64_t id{};
    string login;
    string role;
    string salt_hex;
    string hash_hex;
};


struct AuditEntry {
    string login;
    string action;
    string details;
    string ts;
};

}
