// Wrappers, compiler-made copies, indirect calls and operations that have no tag today.
extern "C" {
void *malloc(unsigned long);
void free(void *);
void *memcpy(void *, const void *, unsigned long);
void *memset(void *, int, unsigned long);
int memcmp(const void *, const void *, unsigned long);
int strcmp(const char *, const char *);
int snprintf(char *, unsigned long, const char *, ...);
}

void mem_copy(void *to, const void *from, unsigned size) { memcpy(to, from, size); }
void mem_zero(void *block, unsigned size) { memset(block, 0, size); }
int str_same(const char *a, const char *b) { return strcmp(a, b) == 0; }
void *checked_alloc(unsigned size) { return malloc(size); }

struct State {
  int values[20];
};
// The compiler turns this assignment into a copy that nobody wrote.
void assign_state(State *out, const State *in) { *out = *in; }
// This one is written.
void copy_state(State *out, const State *in) { mem_copy(out, in, sizeof(*in)); }

void run(char *buffer, const char *input, unsigned length, State *a, State *b) {
  mem_copy(buffer, input, length);
  mem_zero(buffer, 16);
  if (str_same(buffer, input) || memcmp(buffer, input, length) == 0)
    return;
  assign_state(a, b);
  copy_state(a, b);
  void *block = checked_alloc(length);
  free(block);
}

// New memory that leaves through a local whose address was passed on.
struct List {
  void *items[4];
  int count;
};
void keep(List *list, void *const *item) { list->items[list->count++] = *item; }
void change(void **item) { *item = nullptr; }
void *make_kept(List *list) {
  void *made = malloc(32);
  keep(list, &made);
  return made;
}
void *make_lost() {
  void *made = malloc(32);
  change(&made);
  return made;
}

// A virtual call through an interface: only the implementation shows the copy into the caller's block.
struct Stream {
  virtual ~Stream() {}
  virtual void Read(void *to, unsigned size) = 0;
};
struct File : Stream {
  char buffer[64];
  void Read(void *to, unsigned size) override; // the key function, so the class has no debug identifier
  struct Nested {
    virtual ~Nested();
    virtual void Read(int);
  };
};
void File::Read(void *to, unsigned size) { mem_copy(to, buffer, size); }
struct Owner {
  Stream *stream;
  virtual Stream *Get() { return stream; }
};
void load(Stream *stream, char *block) { stream->Read(block, 4); }
void load_through(Owner *owner, char *block) { owner->Get()->Read(block, 5); }
void load_untyped(void *user, char *block) {
  Stream *stream = (Stream *)user;
  stream->Read(block, 6);
}
void close(Stream *stream) { delete stream; }
Stream *open_file() { return new File; }
Owner *own() { return new Owner; }

// The copy goes into the object itself, so it says nothing about what a caller passed.
struct Packer {
  char data[64];
  void Add(const void *from, unsigned size) { mem_copy(data, from, size); }
};
void pack(Packer *packer, const char *text) { packer->Add(text, 8); }

// Two instances of one template: a handler stored in one can never be called through the other.
template <class Argument> struct Handler {
  void (*call)(Argument);
  void operator()(Argument argument) { call(argument); }
};
void on_number(int value) {
  char text[8];
  snprintf(text, sizeof(text), "%d", value);
}
void on_pointer(void *value) { free(value); }
void handlers(Handler<int> *number, Handler<void *> *pointer, void *block) {
  number->call = on_number;
  pointer->call = on_pointer;
  (*number)(4);
  (*pointer)(block);
}

// One of several functions, chosen while the program runs.
void (*finish)(void *);
void finish_free(void *block) { free(block); }
void finish_clear(void *block) { memset(block, 0, 8); }
void choose(int how) { finish = how ? finish_free : finish_clear; }
void finish_any(void *block) { finish(block); }
void unknown_target(void (*done)(void *), void *block) { done(block); }

int only_when_debugging(int value) {
#ifdef DEBUG_MEMORY
  mem_zero(&value, sizeof(value));
#endif
  return value;
}
#ifdef DEBUG_MEMORY
void left_out(char *block) { mem_zero(block, 4); }
#endif
