// The server's class. client.cpp has another class with this name and other virtual functions.
extern "C" void *malloc(unsigned long);
extern "C" void free(void *);

struct Body {
  Body *next;
  void *operator new(unsigned long size) { return malloc(size); }
  void operator delete(void *p) { free(p); }
  virtual ~Body() {}
  virtual void Reset() { next = nullptr; }
  virtual void Tick() {}
};

void reset_all(Body *first) {
  for (Body *body = first; body; body = body->next)
    body->Reset();
}
Body *spawn_server() { return new Body; }
