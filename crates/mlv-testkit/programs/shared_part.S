/* The names of the functions of shared_names.S, as dwz leaves them in a file
 * that several debug files share. Where each description starts, counted from
 * the start of .debug_info, is told to shared_names.S as it is built. */

	.section .debug_abbrev,"",%progbits
	.uleb128 1, 0x3c		/* a part of a unit, with children */
	.byte	1
	.uleb128 0, 0
	.uleb128 2, 0x2e		/* a function: */
	.byte	0
	.uleb128 0x03, 0x08		/* its name */
	.uleb128 0, 0
	.uleb128 0

	.section .debug_info,"",%progbits
	.4byte	.Linfo_end - .Linfo		/* the size of what follows */
.Linfo:
	.2byte	4			/* DWARF 4, */
	.4byte	0			/* the abbreviations above, */
	.byte	8			/* and addresses of 8 bytes */
	.uleb128 1
	.org	SHARED_WORK
	.uleb128 2
	.asciz	"shared_work"
	.org	SHARED_STEP
	.uleb128 2
	.asciz	"shared_step"
	.byte	0
.Linfo_end:

	.section .note.GNU-stack,"",%progbits
