/* C++ functions that no other file can call, inlined and not. GCC writes no
 * linkage name for them in the debug information, only the last part of the
 * name: what they belong to is told by the entries around theirs. For
 * mlv-trace's tests of the names of functions; it is only read, never run. The
 * tests know the lambdas by their lines: see `LAMBDAS` there. */
#define APART __attribute__((noinline))

extern "C" APART void *take(unsigned long size)
{
	static char room[1 << 16];
	__asm__ volatile("" : : "r"(room) : "memory");
	return room + size % sizeof room;
}

namespace lib {
/* Made for a type that no other file has, its functions are not seen by one
 * either. */
template <class T> struct Box {
	T *make(int n) { return static_cast<T *>(take(n * sizeof(T) + 1)); }
};
}

namespace app {
namespace {
struct Item {
	long a, b;
};
struct Pool {
	void *get(int n) { return take(n + 2); }
};
APART void *hidden(int n)
{
	return take(n + 3);
}
}

static void *inlined(int n)
{
	return take(n + 4);
}

static APART void *apart(int n)
{
	return take(n + 5);
}

struct Shop {
	void *open(int n);
};

void *kept[8];

void *Shop::open(int n)
{
	auto first = [](int k) { return take(k + 6); };
	auto second = [n](int k) APART { return take(k + n); };
	lib::Box<Item> box;
	Pool pool;
	kept[0] = first(n);
	kept[1] = second(n);
	kept[2] = box.make(n);
	kept[3] = pool.get(n);
	kept[4] = hidden(n);
	kept[5] = inlined(n);
	kept[6] = apart(n);
	return take(n);
}
}

int main(int argc, char **)
{
	app::Shop shop;
	return shop.open(argc) == app::kept[0];
}
