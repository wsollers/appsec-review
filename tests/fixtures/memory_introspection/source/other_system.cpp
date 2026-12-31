// The build never compiles this file, so only its source describes it.
extern "C" void *malloc(unsigned long);
extern "C" void free(void *);

void *system_alloc(unsigned size) { return malloc(size); }
void system_free(void *block) { free(block); }
void system_run() { system_free(system_alloc(12)); }
