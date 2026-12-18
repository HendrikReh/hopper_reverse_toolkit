// Object-file example. The linker will supply the implementation of add.
extern int add(int value);

int total(int value) {
    return add(value) + 1;
}
