/* What the statements of a model do, in C. Each function follows the definition of the same statement in
   CxxModel/Core.lean or CxxModel/Libc.lean, for a run that reports every error ("strict").

   OBJECTS, MAX and WAYS are defined before this text. An error sets m_bad, and the model stops there. */

#include <stdint.h>
#include <stdlib.h>

typedef __int128 Z;
typedef struct { int object; Z offset; } P; /* A negative object is the null pointer. */

static unsigned char m_data[OBJECTS][MAX];
static _Bool m_set[OBJECTS][MAX]; /* Whether the model knows the byte. */
static uint64_t m_size[OBJECTS], m_align[OBJECTS];
static _Bool m_live[OBJECTS];
static _Bool m_bad;
static _Bool m_onto_itself; /* A copy of more than no bytes to where they already are. */
static _Bool m_way[WAYS];

static _Bool m_refused(P p, uint64_t n, uint64_t align) {
  if (p.object < 0) return 1;
  if (align > 1 && !(m_align[p.object] % align == 0 && p.offset % (Z)align == 0)) return 1;
  if (!m_live[p.object]) return 1;
  return p.offset < 0 || p.offset + (Z)n > (Z)m_size[p.object];
}

static uint64_t m_load(uint64_t n, P p, uint64_t align) {
  uint64_t value = 0;
  if (m_refused(p, n, align)) { m_bad = 1; return 0; }
  for (int k = 0; k < 8; k++)
    if ((uint64_t)k < n) {
      if (!m_set[p.object][(int)p.offset + k]) m_bad = 1;
      value |= (uint64_t)m_data[p.object][(int)p.offset + k] << (8 * k);
    }
  return value;
}

static void m_store(uint64_t n, P p, uint64_t value, uint64_t align) {
  if (m_refused(p, n, align)) { m_bad = 1; return; }
  for (int k = 0; k < 8; k++)
    if ((uint64_t)k < n) {
      m_data[p.object][(int)p.offset + k] = (unsigned char)(value >> (8 * k));
      m_set[p.object][(int)p.offset + k] = 1;
    }
}

static P m_index(P p, Z d) {
  if (p.object < 0) { if (d != 0) m_bad = 1; return p; }
  return (P){p.object, p.offset + d};
}

static P m_field(P p, Z d) {
  if (p.object < 0 || p.offset < 0) { m_bad = 1; return p; }
  return (P){p.object, p.offset + d};
}

static P m_alloca(int object, uint64_t n, uint64_t align) {
  m_size[object] = n; m_align[object] = align; m_live[object] = 1;
  for (int k = 0; k < MAX; k++) m_set[object][k] = 0;
  return (P){object, 0};
}

/* A negative limit means that nothing is known about the array member. */
static _Bool m_outside(P p, uint64_t n, Z limit) {
  return n != 0 && (m_refused(p, n, 1) || (limit >= 0 && (Z)n > limit));
}

static _Bool m_copy_refused(P d, P s, uint64_t n, Z dlimit, Z slimit) {
  if (d.object < 0 || s.object < 0 || m_outside(s, n, slimit) || m_outside(d, n, dlimit)) return 1;
  return n != 0 && d.object == s.object && d.offset != s.offset && d.offset < s.offset + (Z)n && s.offset < d.offset + (Z)n;
}

/* Writes at fixed places what it reads from wherever the source is, which CBMC handles far better than the reverse. */
static void m_copy(P d, P s, uint64_t n, Z dlimit, Z slimit) {
  unsigned char data[MAX];
  _Bool set[MAX];
  if (m_copy_refused(d, s, n, dlimit, slimit)) { m_bad = 1; return; }
  if (n == 0) return;
  if (d.object == s.object && d.offset == s.offset) m_onto_itself = 1;
  for (int k = 0; k < MAX; k++) {
    int from = k - (int)d.offset + (int)s.offset;
    _Bool in = k >= (int)d.offset && k - (int)d.offset < (int)n;
    data[k] = in ? m_data[s.object][from] : 0;
    set[k] = in ? m_set[s.object][from] : 0;
  }
  for (int o = 0; o < OBJECTS; o++)
    for (int k = 0; k < MAX; k++)
      if (o == d.object && k >= (int)d.offset && k - (int)d.offset < (int)n) {
        m_data[o][k] = data[k];
        m_set[o][k] = set[k];
      }
}

/* Deliberately wrong versions, for the controls. */

static uint64_t m_load_unset(uint64_t n, P p, uint64_t align) {
  _Bool before = m_bad;
  _Bool refused = m_refused(p, n, align);
  uint64_t value = m_load(n, p, align);
  m_bad = before || refused;
  return value;
}
