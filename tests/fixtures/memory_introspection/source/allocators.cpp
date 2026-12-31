// One small allocator of each kind, then functions that look like allocators and are not.
#include <vector>
extern "C" void *memset(void *, int, unsigned long);
extern "C" int snprintf(char *, unsigned long, const char *, ...);

// Arena: one block handed out front to back and given back as a whole.
class Arena {
public:
  Arena() : start((char *)malloc(4096)), current(start), end(start + 4096) {}
  ~Arena() { free(start); }
  void *Take(unsigned size) {
    if (current + size > end)
      return nullptr;
    char *result = current;
    current += size;
    return result;
  }
  void Reset() { current = start; }

private:
  char *start, *current, *end;
};

// Fixed pool written by a macro: static storage, one used flag per slot, no heap call at all.
#define MACRO_POOL(TYPE, COUNT)                                                                                        \
  static char gs_PoolData##TYPE[COUNT][sizeof(TYPE)];                                                                  \
  static int gs_PoolUsed##TYPE[COUNT];                                                                                 \
  void *TYPE::operator new(unsigned long, int id) {                                                                    \
    if (gs_PoolUsed##TYPE[id])                                                                                         \
      return nullptr;                                                                                                  \
    gs_PoolUsed##TYPE[id] = 1;                                                                                         \
    memset(gs_PoolData##TYPE[id], 0, sizeof(TYPE));                                                                    \
    return gs_PoolData##TYPE[id];                                                                                      \
  }                                                                                                                    \
  void TYPE::operator delete(void *p) {                                                                                \
    int id = (int)(((char *)p - (char *)gs_PoolData##TYPE) / sizeof(TYPE));                                            \
    gs_PoolUsed##TYPE[id] = 0;                                                                                         \
    memset(gs_PoolData##TYPE[id], 0, sizeof(TYPE));                                                                    \
  }

struct Player {
  int health, armour;
  void *operator new(unsigned long, int id);
  void operator delete(void *p);
};
MACRO_POOL(Player, 16)

// Class-level operator new over the heap.
struct Entity {
  int kind;
  void *operator new(unsigned long size) {
    void *p = malloc(size);
    memset(p, 0, size);
    return p;
  }
  void operator delete(void *p) { free(p); }
};

// Free list linked through the free blocks themselves.
struct Node {
  Node *next;
  int value;
};
class NodeList {
public:
  Node *Get() {
    Node *node = head;
    if (!node)
      return nullptr;
    head = node->next;
    return node;
  }
  void Put(Node *node) {
    node->next = head;
    head = node;
  }

private:
  Node *head;
};

// Free list linked by slot numbers inside a container.
struct Sample {
  short *data;
  int next_free;
};
class Sounds {
public:
  Sample *AllocSample() {
    if (first_free < 0)
      return nullptr;
    Sample *sample = &samples[first_free];
    first_free = sample->next_free;
    return sample;
  }
  void FreeSample(int index) {
    samples[index].next_free = first_free;
    first_free = index;
  }

private:
  std::vector<Sample> samples;
  int first_free;
};

// Ring: the cursor goes back to the start and overwrites the oldest block.
class Ring {
public:
  void *Allocate(unsigned size) {
    if (at + size > sizeof(buffer))
      at = 0;
    char *result = buffer + at;
    at += size;
    return result;
  }

private:
  char buffer[1024];
  unsigned at;
};

// The next call overwrites what the last one returned.
const char *Describe(int value) {
  static char text[32];
  snprintf(text, sizeof(text), "%d", value);
  return text;
}

// A new element's address, which growth of the container later invalidates.
struct Button {
  int x, y;
};
class Menu {
public:
  Button *NewButton() {
    buttons.emplace_back();
    return &buttons.back();
  }
  void Clear() { buttons.clear(); }

private:
  std::vector<Button> buttons;
};

// Not allocators ------------------------------------------------------------------------------------

struct Image {
  int width, height;
  unsigned char *pixels;
};
// Returns new memory, but from malloc: it wraps an allocator and is not one.
unsigned char *Resize(const Image *image, int width) {
  unsigned char *pixels = (unsigned char *)malloc(width * image->height);
  for (int i = 0; i < width * image->height; i++)
    pixels[i] = image->pixels[i % (image->width * image->height)];
  return pixels;
}

// Finds an existing entry by number.
Button *Find(std::vector<Button> &buttons, int index) {
  while (buttons.size() <= (unsigned long)index)
    buttons.push_back(Button());
  return &buttons[index];
}

// Moves the caller's own pointer forward, like an arena, but owns no memory.
const char *Word(const char **text) {
  const char *start = *text;
  while (**text && **text != ' ')
    (*text)++;
  return start;
}

// Reads the next bytes of a message it was given.
struct Unpacker {
  const unsigned char *data;
  int offset, size;
  const unsigned char *Raw(int count) {
    if (offset + count > size)
      return nullptr;
    const unsigned char *result = data + offset;
    offset += count;
    return result;
  }
};

int use() {
  Arena arena;
  arena.Take(8);
  arena.Reset();
  Player *player = new (3) Player;
  delete player;
  Entity *entity = new Entity;
  delete entity;
  NodeList nodes;
  nodes.Put(nodes.Get());
  Sounds sounds;
  sounds.AllocSample();
  sounds.FreeSample(1);
  Ring ring;
  ring.Allocate(4);
  Menu menu;
  menu.NewButton();
  menu.Clear();
  std::vector<Button> list;
  Find(list, 2);
  const char *text = Describe(4);
  Word(&text);
  Unpacker unpacker = {nullptr, 0, 0};
  unpacker.Raw(4);
  Image image = {1, 1, nullptr};
  free(Resize(&image, 2));
  return 0;
}

// The same free list, but callers get the slot number instead of the block.
class Containers {
public:
  int CreateContainer() {
    if (first_free < 0)
      return -1;
    int index = first_free;
    first_free = slots[index].next_free;
    return index;
  }
  void DeleteContainer(int index) {
    slots[index].next_free = first_free;
    first_free = index;
  }

private:
  std::vector<Sample> slots;
  int first_free;
};

void use_numbers(Containers &containers) {
  containers.DeleteContainer(containers.CreateContainer());
}
