#include "server.hpp"
#include "box.tcc"

Server::Server(int port) {
    port_ = port;
}

Server first(1);

int last_line_is_not_the_return(int n) {
    Counter counter;
    if (n > 0) {
        Counter second;
        n += second.after;
    }
    return n + counter.before;
}

int with_a_lambda(int n) {
    int total = 0;
    auto add = [&](int x) {
        total += x;
        n -= 1;
        return total;
    };
    return add(n);
}

int with_a_local_class(int n) {
    struct Local {
        int value = next_id();
        int get() { return value; }
        int more = next_id();
    } local;
    return local.get() + n;
}

int with_a_default_argument() {
    Plain plain;
    Box<int> box;
    box.put(plain.sum(), 1);
    return first.id() + first.port() + box.rows[1];
}
