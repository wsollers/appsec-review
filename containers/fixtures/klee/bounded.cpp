// C++17 fixture for libc++, exceptions and std::mutex. KLEE_FIXTURE_UNSAFE widens the accepted
// index by one.
#include <klee/klee.h>

#include <cstddef>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <vector>

namespace fixture {

#ifdef KLEE_FIXTURE_UNSAFE
constexpr std::size_t kSlack = 1;
#else
constexpr std::size_t kSlack = 0;
#endif

class Table {
public:
    std::optional<int> lookup(std::size_t index) {
        std::lock_guard<std::mutex> guard(mutex_);
        if (index > 6) {
            throw std::out_of_range("index");
        }
        if (index >= values_.size() + kSlack) {
            return std::nullopt;
        }
        return values_[index];
    }

private:
    std::mutex mutex_;
    std::vector<int> values_{1, 2, 3, 4};
};

}  // namespace fixture

int main() {
    std::size_t index;
    klee_make_symbolic(&index, sizeof index, "index");
    fixture::Table table;
    bool caught = false;
    try {
        if (auto value = table.lookup(index); value.has_value()) {
            klee_assert(*value > 0);
        }
    } catch (const std::exception &) {
        caught = true;
    }
    klee_assert(caught == (index > 6));
    return 0;
}
