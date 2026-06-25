#pragma once
#include <string>
#include <vector>
#include <optional>
#include "models.hpp"


using namespace std;
namespace router {

class Database {
public:

    explicit Database(const string& conn_string);
    ~Database();


    Database(const Database&) = delete;
    Database& operator=(const Database&) = delete;


    vector<Station> load_stations();
    vector<Edge>    load_edges();


    optional<int64_t> station_id_by_code(const string& code);


    int64_t add_station(const string& code, const string& name);


    void delete_station(int64_t id);


    void add_edge(int64_t from_id, int64_t to_id, double distance_km,
                  double cost_rub, double time_hours, int max_hazard,
                  bool electrified);


    void delete_edge(int64_t id);


    optional<User> find_user(const string& login);


    void create_user(const string& login, const string& role,
                     const string& salt_hex, const string& hash_hex);


    void delete_user(const string& login);


    vector<User> list_users();


    void write_audit(const string& login, const string& action,
                     const string& details);


    vector<AuditEntry> recent_audit(int limit);


    optional<string> get_setting(const string& key);
    void set_setting(const string& key, const string& value);

private:
    struct Impl;
    Impl* impl_;
};

}
