// Says where its variables and functions are, by their names in C++, for the tests of what
// memlive calls the memory under the cursor. Its lines are those of variables.c.
#include <cstdio>
#include <cstring>
#include <unistd.h>

namespace shop {

template <class T>
struct Cache {
    static T table[16];
    __attribute__((noinline)) static T look(T at) { return table[at % 16]++; }
};
template <class T>
T Cache<T>::table[16] = {1};

struct Shape {
    static long made;
    Shape() { made++; }
    virtual double area() const { return 1; }
    virtual ~Shape() {}
};
long Shape::made = 3;

namespace {
int hidden[20] = {4};
}

// Each thread has its own, and a guard says whether this one has been made.
Shape &once() {
    static Shape shape;
    return shape;
}

}  // namespace shop

static void say(const char *kind, const void *at, size_t size, const char *name) {
    printf("%s %#lx %zu %s\n", kind, reinterpret_cast<unsigned long>(at), size, name);
}

int main() {
    using namespace shop;
    say("variable", Cache<int>::table, sizeof Cache<int>::table, "shop::Cache<int>::table");
    say("variable", Cache<long>::table, sizeof Cache<long>::table, "shop::Cache<long>::table");
    say("variable", &Shape::made, sizeof Shape::made, "shop::Shape::made");
    say("variable", hidden, sizeof hidden, "shop::(anonymous namespace)::hidden");
    say("variable", &once(), sizeof(Shape), "shop::once()::shape");
    say("function", reinterpret_cast<void *>(Cache<int>::look), 0, "shop::Cache<int>::look(int)");
    // The table of its virtual functions has two words before the place that it points to.
    void **table;
    memcpy(&table, static_cast<void *>(&once()), sizeof table);
    say("table", table - 2, 0, "vtable for shop::Shape");
    printf("looked %d %ld\n", Cache<int>::look(1), Cache<long>::look(1));
    puts("ready");
    fflush(stdout);
    // Until the test ends it.
    for (;;) pause();
}
