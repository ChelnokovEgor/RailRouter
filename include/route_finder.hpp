#pragma once
#include <vector>
#include <unordered_map>
#include "models.hpp"

using namespace std;
namespace router {

class RouteFinder {
public:
    RouteFinder(const vector<Station>& stations, const vector<Edge>& edges);

    Route find(int64_t from_id, int64_t to_id, Criterion criterion, HazardClass hazard) const;

private:
    unordered_map<int64_t, vector<Edge>> adjacency_;

    static double weight_of(const Edge& e, Criterion c);
};

}
