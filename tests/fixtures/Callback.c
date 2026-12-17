// Compile for arm64 and arm64e to compare plain and authenticated calls.
// No execution is required. The tests locate the call in the compiler output.
typedef long (*Renderer)(long);

__attribute__((noinline)) long double_page(long page) {
    return page * 2;
}

__attribute__((noinline)) long preview(Renderer render, long page) {
    return render(page) + 1;
}

int main(void) {
    return (int)preview(double_page, 3);
}
