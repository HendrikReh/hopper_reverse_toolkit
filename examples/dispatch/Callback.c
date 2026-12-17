#include "Calls.h"

static long double_page(long page) { return page * 2; }

__attribute__((noinline)) long via_callback(long (*render)(long), long page) {
    return render(page) + 1;
}

long run_callback(long page) {
    return via_callback(double_page, page) + 2;
}
