#include "Calls.h"

struct Canvas {
    virtual long draw(long page) const = 0;
};

struct Paper final : Canvas {
    long draw(long page) const override { return page * 4; }
};

__attribute__((noinline)) long via_virtual(const Canvas &canvas, long page) {
    return canvas.draw(page) + 1;
}

long run_virtual(long page) {
    Paper paper;
    return via_virtual(paper, page) + 2;
}
