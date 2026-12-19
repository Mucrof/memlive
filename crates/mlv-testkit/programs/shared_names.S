/* A program of two functions, shared_work and, inlined in it, shared_step,
 * whose names are in another file, shared_part.S, for mlv-trace's tests of
 * the names it gives the frames of a stack. It is only read, never run.
 *
 * dwz makes debug files like these two: it moves what several files describe
 * alike into one more file, and leaves references to it. Here the debug
 * information (DWARF 4) is written by hand, as dwz is seldom installed. Only
 * the line table is the assembler's, from the .loc directives. */

#ifdef __aarch64__
#define FOUR_BYTES	nop
#else
#define FOUR_BYTES	nop; nop; nop; nop
#endif

	.file	1 "shared_names.c"
	.text
	.globl	_start
	.type	_start, %function
_start:
	FOUR_BYTES
	FOUR_BYTES
	.size	_start, 8

.Lwork:
	.loc	1 10
	FOUR_BYTES
	FOUR_BYTES
.Lstep:
	.loc	1 20
	FOUR_BYTES
	FOUR_BYTES
.Lstep_end:
	.loc	1 12
	FOUR_BYTES
	FOUR_BYTES
.Lwork_end:

	.section .debug_line,"",%progbits
.Llines:

	.section .debug_abbrev,"",%progbits
	.uleb128 1, 0x11		/* a compilation unit, with children: */
	.byte	1
	.uleb128 0x11, 0x01		/* its first address, */
	.uleb128 0x12, 0x07		/* its size, */
	.uleb128 0x10, 0x17		/* its line table, */
	.uleb128 0x03, 0x08		/* and the name of its source */
	.uleb128 0, 0
	.uleb128 2, 0x2e		/* a function, with children: */
	.byte	1
	.uleb128 0x31, 0x1f20		/* its description in the other file, */
	.uleb128 0x11, 0x01		/* its first address, */
	.uleb128 0x12, 0x07		/* and its size */
	.uleb128 0, 0
	.uleb128 3, 0x1d		/* a function inlined there: */
	.byte	0
	.uleb128 0x31, 0x1f20		/* the same, */
	.uleb128 0x11, 0x01
	.uleb128 0x12, 0x07
	.uleb128 0x58, 0x0b		/* and the file */
	.uleb128 0x59, 0x0b		/* and line of the call */
	.uleb128 0, 0
	.uleb128 0

	.section .debug_info,"",%progbits
	.4byte	.Linfo_end - .Linfo	/* the size of what follows */
.Linfo:
	.2byte	4			/* DWARF 4, */
	.4byte	0			/* the abbreviations above, */
	.byte	8			/* and addresses of 8 bytes */
	.uleb128 1
	.8byte	.Lwork
	.8byte	.Lwork_end - .Lwork
	.4byte	.Llines
	.asciz	"shared_names.c"
	.uleb128 2
	.4byte	SHARED_WORK
	.8byte	.Lwork
	.8byte	.Lwork_end - .Lwork
	.uleb128 3
	.4byte	SHARED_STEP
	.8byte	.Lstep
	.8byte	.Lstep_end - .Lstep
	.byte	1, 11
	.byte	0			/* no more children of the function, */
	.byte	0			/* nor of the unit */
.Linfo_end:

	/* The other file: its path and its build ID. */
	.section .gnu_debugaltlink,"",%progbits
	.asciz	"shared-part"
	.4byte	0x11111111, 0x11111111, 0x11111111, 0x11111111, 0x11111111

	.section .note.GNU-stack,"",%progbits
