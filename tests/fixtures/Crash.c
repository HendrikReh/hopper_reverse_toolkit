/* A small program with one faulting load and one failed check. Tests never run it. */
struct node {
    long next[3];
    int value;
};

__attribute__((noinline)) int read_node(const struct node *node) { return node->value + 1; }

__attribute__((noinline)) void check(int value) {
    if (value != 3) __builtin_trap();
}

int main(int argc, char **argv) {
    (void)argv;
    check(argc);
    return read_node(argc > 3 ? (const struct node *)argv : 0) + 1;
}
