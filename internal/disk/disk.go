// Package disk tells how much room is left.
package disk

// Low reports whether a disk is so full that logs may soon be lost: less than 5 %, but on big
// disks not before 5 GB.
func Low(free, total uint64) bool { return total > 0 && free < min(total/20, 5<<30) }
