#include "route_finder.hpp"
#include <iostream>
#include <cassert>
#include <cmath>

using namespace std;
using namespace router;

static vector<Station> make_stations() {
    return {
        {1, "A", "A"}, {2, "B", "B"}, {3, "C", "C"}, {4, "D", "D"}, {5, "E", "E"}
    };
}

static vector<Edge> make_edges() {
    return {
        {1, 2,  100,  1000,  2,   3},
        {2, 3,  100,  1000,  2,   3},
        {1, 3,  250,   500,  9,   3},
        {3, 4,  100,  1000,  2,   0},
        {1, 4,  500,  9000, 10,   3},
        {4, 5,  100,  1000,  2,   3}
    };
}

static int tests_run = 0, tests_passed = 0;
#define CHECK(cond) do { ++tests_run; if (cond) { ++tests_passed; } \
    else { cerr << "ПРОВАЛ: " #cond " (строка " << __LINE__ << ")\n"; } } while(0)

int main() {
    RouteFinder finder(make_stations(), make_edges());

    {
        Route r = finder.find(1, 3, Criterion::Distance, HazardClass::General);
        CHECK(r.found);
        CHECK(abs(r.total_distance_km - 200.0) < 1e-9);
        CHECK(r.station_ids.size() == 3);
    }

    {
        Route r = finder.find(1, 3, Criterion::Cost, HazardClass::General);
        CHECK(r.found);
        CHECK(abs(r.total_cost_rub - 500.0) < 1e-9);
        CHECK(r.station_ids.size() == 2);
    }

    {
        Route r = finder.find(1, 5, Criterion::Distance, HazardClass::General);
        CHECK(r.found);
        CHECK(abs(r.total_distance_km - 400.0) < 1e-9);
    }

    {
        Route r = finder.find(1, 5, Criterion::Distance, HazardClass::Explosive);
        CHECK(r.found);
        CHECK(abs(r.total_distance_km - 600.0) < 1e-9);
    }

    {
        Route r = finder.find(1, 999, Criterion::Distance, HazardClass::General);
        CHECK(!r.found);
    }

    cout << "Пройдено тестов: " << tests_passed << "/" << tests_run << "\n";
    return (tests_passed == tests_run) ? 0 : 1;
}
