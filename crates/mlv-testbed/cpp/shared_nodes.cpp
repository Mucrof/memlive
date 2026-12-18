// A program whose blocks the standard library makes for it, through
// std::make_shared, built with -O0 so that none of the library's functions
// are inlined: each is a frame of the blocks' stacks, under its own name.
// Two functions ask for the blocks, and each is the site of its own:
//
//   open_sessions  24 blocks;
//   load_users     8 blocks.
//
// It holds every block until it ends.
#include <cstddef>
#include <memory>

struct Node {
	long value[6];
};

// Never destroyed, so that every block is held until the program ends: a
// union's members are destroyed only where its destructor says so.
union Kept {
	std::shared_ptr<Node> node[32];
	Kept() : node{} {}
	~Kept() {}
};

static Kept kept;

static void open_sessions(std::size_t from)
{
	for (std::size_t i = 0; i < 24; i++)
		kept.node[from + i] = std::make_shared<Node>();
}

static void load_users(std::size_t from)
{
	for (std::size_t i = 0; i < 8; i++)
		kept.node[from + i] = std::make_shared<Node>();
}

int main()
{
	open_sessions(0);
	load_users(24);
	return 0;
}
