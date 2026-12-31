#include <string.h>

struct record { char tag[4]; char body[12]; };

int read_at(const unsigned char *data, unsigned size, unsigned at)
{
  if (at > size)
    return -1;
  return data[at];
}

int read_at_fixed(const unsigned char *data, unsigned size, unsigned at)
{
  if (at >= size)
    return -1;
  return data[at];
}

void set_tag(struct record *out, const char *text, unsigned size)
{
  if (size <= sizeof(*out))
    memcpy(out->tag, text, size);
}

int find_marker(const unsigned char *data, unsigned size)
{
  unsigned i;
  for (i = 0; i < size; ++i)
    if (data[i] == 0x7f && i == 200)
      return 1;
  return 0;
}

unsigned mix(unsigned seed)
{
  unsigned i;
  for (i = 0; i < 64; ++i)
    seed = seed * 33u + i;
  return seed;
}

int lookup(int key);

int pick(int key)
{
  static const int table[4] = {1, 2, 3, 4};
  return table[lookup(key)];
}
