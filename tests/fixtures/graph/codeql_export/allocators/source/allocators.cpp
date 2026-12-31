// Project allocators whose size argument is, or is not, clear from the parameter names.
typedef decltype(sizeof(0)) size_type;

char *Pool_AllocAligned(size_type size, size_type align);
char *Pool_AllocSigned(int size, unsigned flags);
char *Pool_AllocTagged(unsigned tag, int numBytes);
char *Pool_Realloc(void *old, size_type in_uOldSize, size_type in_uNewSize);
char *Pool_AllocArray(int count, int elemSize);
char *Pool_AllocPlain(unsigned);
char *Pool_AllocRequest(unsigned req, unsigned align);
char *Pool_AllocItems(int numItems);
char *Pool_AllocPair(size_type, size_type);
char *Pool_AllocGrid(int numRows, int numColumns);
char *Pool_AllocSlot(unsigned slotIndex);
char *Pool_AllocFlagged(int amount, unsigned flags);
char *Pool_AllocNode();
char *NodeAlloc(size_type size);
char *Pool_AllocPaged(size_type amount, size_type pageSize);
char *Pool_AllocRows(int numRows, int size);
void *Pool_Dealloc(void *block, size_type size);

void use(int a, int b) {
  Pool_AllocAligned(a, b);
  Pool_AllocSigned(a, b);
  Pool_AllocTagged(a, b);
  Pool_Realloc(0, a, b);
  Pool_AllocArray(a, b);
  Pool_AllocPlain(a);
  Pool_AllocRequest(a, b);
  Pool_AllocItems(a);
  Pool_AllocPair(a, b);
  Pool_AllocGrid(a, b);
  Pool_AllocSlot(a);
  Pool_AllocFlagged(a, b);
  Pool_AllocNode();
  Pool_Dealloc(0, a);
  NodeAlloc(a);
  Pool_AllocPaged(a, b);
  Pool_AllocRows(a, b);
}
