//go:build unix

package safefs

import "syscall"

const openNonBlockFlag = syscall.O_NONBLOCK
