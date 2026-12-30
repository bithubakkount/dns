package app

import (
	"errors"
	"fmt"
	"os/user"
	"strconv"
	"syscall"
)

// dropPrivileges gives up root for good. Root is only needed to open port 53,
// so this runs after that and before the first packet is read. It does nothing
// when not running as root, or when name is "root".
func dropPrivileges(name string) (dropped bool, err error) {
	if syscall.Geteuid() != 0 || name == "root" {
		return false, nil
	}
	u, err := user.Lookup(name)
	if err != nil {
		return false, err
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return false, err
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return false, err
	}
	if uid == 0 {
		return false, fmt.Errorf("user %q is root under another name", name)
	}
	// The order matters: without root, groups can no longer be changed.
	if err := syscall.Setgroups([]int{gid}); err != nil {
		return false, fmt.Errorf("setgroups: %w", err)
	}
	if err := syscall.Setgid(gid); err != nil {
		return false, fmt.Errorf("setgid: %w", err)
	}
	if err := syscall.Setuid(uid); err != nil {
		return false, fmt.Errorf("setuid: %w", err)
	}
	if syscall.Geteuid() == 0 || syscall.Setuid(0) == nil {
		return false, errors.New("root could be regained")
	}
	return true, nil
}
