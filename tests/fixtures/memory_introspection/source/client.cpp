// Here slot 2 holds Destroy, where the server's class has Reset.
extern "C" void *malloc(unsigned long);
extern "C" void free(void *);

struct Body {
  Body *next;
  void *operator new(unsigned long size) { return malloc(size); }
  void operator delete(void *p) { free(p); }
  virtual ~Body() {}
  virtual void Destroy() { delete this; }
};

void destroy(Body *body) { body->Destroy(); }
Body *spawn_client() { return new Body; }
