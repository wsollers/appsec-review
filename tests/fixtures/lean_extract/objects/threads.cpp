// One Cell for each way in which two threads can or cannot meet. threads.ll is this file, compiled with clang 18
// and line tables. read<N> takes a Cell<N>, and only the comments below say who else writes one.
#include <atomic>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <pthread.h>
#include <thread>
#include <vector>

template <int N> struct Cell { int pad; int value; };
template <int N> __attribute__((noinline)) int read(const Cell<N> *cell) { return cell->value; }

// 0: a thread is given the object. 1: a lambda has a reference to it. 2: it is the object of the member function.
void *given(void *cell) { static_cast<Cell<0> *>(cell)->value = 1; return nullptr; }
struct Worker : Cell<2> { void run() { value = 1; } };
// 3: a variable of the program. 4: written by a signal handler. 5: by a function that the exit of a thread runs.
Cell<3> known; Cell<4> flagged; Cell<5> last;
void on_signal(int) { flagged.value = 1; }
void at_exit() { last.value = 1; }
// 6: through a virtual function. 7: through a pointer in a container.
struct Task { virtual ~Task() = default; virtual void step() = 0; };
struct Write : Task { Cell<6> cell{}; void step() override { cell.value = 1; } };
Write task; Task *next_task = &task;
std::vector<Cell<7> *> cells;
// 8: only one thread, but another one could run the same code. 9: a function of this file starts what it is given.
Cell<8> twice;
void *both(void *) { twice.value = read(&twice) + 1; return nullptr; }
Cell<9> passed;
void *start_passed(void *) { passed.value = 1; return nullptr; }
void launch(void *(*what)(void *)) { pthread_t id; pthread_create(&id, nullptr, what, nullptr); }
// 10: all of it is overwritten. 11: by an atomic operation.
Cell<10> copied; std::atomic<int> *shared_number; Cell<11> counted;

// 20, 21: every thread makes its own. 22: every thread has one. 23: nobody can write it.
int on_stack() { Cell<20> cell{}; cell.value = 1; return read(&cell); }
int on_heap() { auto cell = std::make_unique<Cell<21>>(); cell->value = 1; return read(cell.get()); }
thread_local Cell<22> mine; const Cell<23> fixed{1, 2};
int own() { mine.value = 1; return on_stack() + on_heap() + read(&mine) + read(&fixed); }
// 24: only the part that nobody reads is written. 25: written before a thread gets it, 26: by nothing that runs.
Cell<24> half; Cell<25> looked_at; Cell<26> unused;
void never() { unused.value = 1; }

void *work(void *) {
    known.value = 1; next_task->step(); cells[0]->value = 1; half.pad = 1;
    std::memset(&copied, 0, sizeof copied); shared_number->fetch_add(1);
    int seen = own() + read(&looked_at);
    if (seen == 99) std::exit(1);
    return nullptr;
}

int main() {
    pthread_t id; Cell<1> captured{}; Worker worker{}; Cell<7> kept{};
    auto *cell = static_cast<Cell<0> *>(std::calloc(1, sizeof(Cell<0>)));
    cells.push_back(&kept); shared_number = reinterpret_cast<std::atomic<int> *>(&counted.value);
    std::atexit(at_exit); std::signal(SIGINT, on_signal);
    pthread_create(&id, nullptr, given, cell); pthread_create(&id, nullptr, work, nullptr);
    launch(start_passed); launch(both);
    std::thread first([&captured] { captured.value = 1; }), second(&Worker::run, &worker);
    int seen = read(cell) + read(&captured) + read<2>(&worker) + read(&known) + read(&flagged) + read(&last);
    seen += read(&task.cell) + read(&kept) + read(&passed) + read(&copied) + read(&counted);
    seen += own() + read(&half) + read(&looked_at) + read(&unused);
    first.join(); second.join();
    return seen;
}
