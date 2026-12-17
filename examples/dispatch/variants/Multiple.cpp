#include "Multiple.h"

struct Cover {
    virtual long number() const = 0;
};

struct Canvas {
    virtual long draw(long page) const = 0;
};

struct Duplex final : Cover, Canvas {
    long offset;
    explicit Duplex(long n) : offset(n) {}
    long number() const override { return offset; }
    long draw(long page) const override { return page + offset; }
};

// The Canvas subobject has its own vptr. Calling through it requires an adjustment.
extern "C" __attribute__((noinline)) long via_multiple(const Canvas &canvas, long page) {
    return canvas.draw(page) + 1;
}

long run_multiple(long page) {
    Duplex paper(page + 2);
    return via_multiple(paper, page) + 3;
}
