#pragma once
int next_id();

class Server {
public:
    explicit Server(int port);
    int early = next_id();

    int port() const {
        return port_;
    }

    int id(int extra = next_id()) {
        return late + extra;
    }

private:
    int port_ = 0;
    int late = next_id();
};

// Nobody writes a constructor for this one.
struct Plain {
    int first = next_id();
    int sum() { return first + last; }
    int last = next_id();
};

struct Counter {
    int before = next_id();
    Counter() {
        before += 1;
    }
    int after = next_id();
    ~Counter() {
        next_id();
    }
};

template <typename T>
struct Box {
    void put(const T &value, int where);
    T rows[4];
};
