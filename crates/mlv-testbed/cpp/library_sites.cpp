// library-sites: as library_sites.c, with C++'s library. Without
// optimization its functions are on the stacks; with it most are inlined, and
// only the debug information names them.
#include <algorithm>
#include <cstdlib>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#define OWN __attribute__((noinline))

// The compiler takes what `p` points to for used, and leaves its allocation in.
// As the last thing in a function, it also keeps the call before it from being a
// jump, which would leave no frame of the function.
template <class T> void keep(T *p) { __asm__ volatile("" : : "r"(p) : "memory"); }

static const std::string text(100, 'x');

// A class's own operator new is a function of the program like any other, and
// the site of the objects it makes.
struct Pooled {
    static void *operator new(size_t n) { return ::operator new(n); }
    char bytes[100];
};

// An allocator of the program's own, whose functions are sites.
template <class T> struct Arena {
    using value_type = T;
    OWN T *allocate(size_t n) {
        T *p = static_cast<T *>(malloc(n * sizeof(T)));
        keep(p);
        return p;
    }
    OWN void deallocate(T *p, size_t) { free(p); }
};

// A namespace of the program's own, named as a crate of Rust's library.
namespace alloc {
OWN void fill_table() { keep(new int[100]); }
}  // namespace alloc

OWN void uses_new() { keep(new int[100]); }
OWN void uses_class_new() { keep(new Pooled); }
OWN void uses_own_allocator() { keep((new std::vector<int, Arena<int>>(100))->data()); }
OWN void uses_own_namespace() { alloc::fill_table(); keep(&text); }
OWN void uses_string_plus() { keep(new std::string("Hello, " + text)); }
OWN void uses_string_append() { std::string s = text; s += text; keep(&s); }
OWN void uses_to_string() { std::string s = std::to_string(1e40); keep(&s); }
OWN void uses_list() { std::list<std::string> l(3, text); keep(&l); }
OWN void uses_map() { std::map<std::string, int> m; m[text] = 1; keep(&m); }
OWN void uses_unordered_map() { std::unordered_map<std::string, int> m; m[text] = 1; keep(&m); }
OWN void uses_make_unique() { auto p = std::make_unique<std::string>(text); keep(&p); }
OWN void uses_make_shared() { auto p = std::make_shared<std::string>(text); keep(&p); }
OWN void uses_stream() { std::ostringstream o; o << text << 1 << text; std::string s = o.str(); keep(&s); }

OWN void uses_vector() {
    std::vector<int> v;
    for (int i = 0; i < 100; i++) v.push_back(i);
    keep(&v);
}

OWN void uses_function() {
    char captured[100] = {1};
    std::function<int()> f = [captured] { return captured[3]; };
    keep(&f);
}

OWN void uses_exception() {
    try {
        throw std::runtime_error(text);
    } catch (std::exception &e) {
        keep(&e);
    }
}

OWN void uses_stable_sort() {
    std::vector<int> v(1000);
    std::stable_sort(v.begin(), v.end());
    keep(&v);
}

// Its closure allocates in the new thread, and is a site there.
OWN void uses_thread() {
    std::thread([] { keep(new int[100]); }).join();
}

int main() {
    uses_new();
    uses_class_new();
    uses_own_allocator();
    uses_own_namespace();
    uses_string_plus();
    uses_string_append();
    uses_to_string();
    uses_list();
    uses_map();
    uses_unordered_map();
    uses_make_unique();
    uses_make_shared();
    uses_stream();
    uses_vector();
    uses_function();
    uses_exception();
    uses_stable_sort();
    uses_thread();
}
