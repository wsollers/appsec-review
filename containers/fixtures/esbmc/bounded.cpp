// C++17 fixture. ESBMC_FIXTURE_UNSAFE widens the accepted index by one.
#include <cstddef>
#include <optional>

namespace fixture {

template <typename T, std::size_t N>
class Table {
public:
    [[nodiscard]] constexpr std::size_t size() const noexcept { return N; }
    T values[N]{};
};

#ifdef ESBMC_FIXTURE_UNSAFE
constexpr std::size_t kSlack = 1;
#else
constexpr std::size_t kSlack = 0;
#endif

static std::optional<int> lookup(const Table<int, 4> &table, std::size_t index) {
    if (index >= table.size() + kSlack) {
        return std::nullopt;
    }
    return table.values[index];
}

int sum_all(const Table<int, 4> &table) {
    int total = 0;
    for (std::size_t i = 0; i < table.size() + kSlack; ++i) {
        total ^= table.values[i];
    }
    return total;
}

}  // namespace fixture

extern "C" std::size_t esbmc_fixture_index();

void check_lookup() {
    fixture::Table<int, 4> table;
    if (auto value = fixture::lookup(table, esbmc_fixture_index()); value.has_value()) {
        (void)*value;
    }
}

void check_loop() {
    fixture::Table<int, 4> table;
    (void)fixture::sum_all(table);
}
