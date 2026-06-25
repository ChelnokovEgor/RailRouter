#include "route_finder.hpp"

#include <queue>
#include <limits>
#include <algorithm>

using namespace std;

namespace router {

RouteFinder::RouteFinder(const vector<Station>& stations,
                         const vector<Edge>& edges) {
    for (const auto& s : stations)
        adjacency_.try_emplace(s.id);
    for (const auto& e : edges)
        adjacency_[e.from_id].push_back(e);
}

double RouteFinder::weight_of(const Edge& e, Criterion c) {
    switch (c) {
        case Criterion::Distance: return e.distance_km;
        case Criterion::Cost: return e.cost_rub;
        case Criterion::Time: return e.time_hours;
    }
    return e.distance_km;
}

Route RouteFinder::find(int64_t from_id, int64_t to_id, Criterion criterion, HazardClass hazard) const {
    Route result;

    constexpr double INF = numeric_limits<double>::infinity();
    unordered_map<int64_t, double>  dist;
    unordered_map<int64_t, int64_t> prev;

    for (const auto& [id, _] : adjacency_)
        dist[id] = INF;


    if (dist.find(from_id) == dist.end() || dist.find(to_id) == dist.end())
        return result;

    dist[from_id] = 0.0;


    using PQItem = pair<double, int64_t>;
    priority_queue<PQItem, vector<PQItem>, greater<>> pq;
    pq.push({0.0, from_id});

    while (!pq.empty()) {
        auto [d, u] = pq.top();
        pq.pop();

        if (u == to_id) break;
        if (d > dist[u]) continue;

        auto it = adjacency_.find(u);
        if (it == adjacency_.end()) continue;

        for (const auto& e : it->second) {
            if (static_cast<int>(hazard) > e.max_hazard)
                continue;

            const double nd = d + weight_of(e, criterion);
            if (nd < dist[e.to_id]) {
                dist[e.to_id] = nd;
                prev[e.to_id] = u;
                pq.push({nd, e.to_id});
            }
        }
    }

    if (dist[to_id] == INF)
        return result;


    vector<int64_t> path;
    for (int64_t at = to_id; ; at = prev[at]) {
        path.push_back(at);
        if (at == from_id) break;
    }
    reverse(path.begin(), path.end());


    result.station_ids = path;
    for (size_t i = 0; i + 1 < path.size(); ++i) {
        const auto& outs = adjacency_.at(path[i]);
        const Edge* chosen = nullptr;
        for (const auto& e : outs) {
            if (e.to_id != path[i + 1]) continue;
            if (static_cast<int>(hazard) > e.max_hazard) continue;
            if (!chosen || weight_of(e, criterion) < weight_of(*chosen, criterion))
                chosen = &e;
        }
        if (chosen) {
            result.total_distance_km += chosen->distance_km;
            result.total_cost_rub += chosen->cost_rub;
            result.total_time_hours += chosen->time_hours;
        }
    }
    result.found = true;
    return result;
}

}
