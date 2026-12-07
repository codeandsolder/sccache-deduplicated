#include <stdlib.h>

#if !defined(SCCACHE_TEST_DEFINE)
#error SCCACHE_TEST_DEFINE is not defined
#endif

#define foo(x)                                                                 \
  {                                                                            \
    if (x) {                                                                   \
      abort();                                                                 \
    }                                                                          \
  }

void bar() { foo(0); }
