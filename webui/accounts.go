// SPDX-License-Identifier: Apache-2.0 OR MIT

package webui

import (
	"slices"
	"sync"

	"src.kyanite.computer/core/identity"
	"src.kyanite.computer/core/session"
	v1 "src.kyanite.computer/schema/gen/go/schema/v1"
)

// checkedAccounts are the accounts a CredentialChecker let in, for a session
// table: a checker has no list of them and tells no changes. The sessions of
// an account end when it comes back with another role, and when it gives way
// to others as there are more than the table has room for.
type checkedAccounts struct {
	check CredentialChecker

	mu   sync.Mutex
	list []identity.Account // the latest login last
	gen  uint64
}

var _ session.Accounts = (*checkedAccounts)(nil)

// login does what the Authenticate method of an identity.Store does.
func (c *checkedAccounts) login(username, password, _ string) (identity.Account, error) {
	r, ok := c.check(username, password)
	if !ok {
		return identity.Account{}, identity.ErrInvalidLogin
	}
	role := identityRole(r)
	c.mu.Lock()
	defer c.mu.Unlock()
	acc := identity.Account{Name: username, Role: role, Enabled: true}
	if i := c.index(username); i >= 0 {
		if c.list[i].Role == role {
			acc.Gen = c.list[i].Gen
		}
		c.list = slices.Delete(c.list, i, i+1)
	} else if len(c.list) >= c.MaxAccounts() {
		c.list = slices.Delete(c.list, 0, 1)
	}
	if acc.Gen == 0 {
		c.gen++
		acc.Gen = c.gen
	}
	c.list = append(c.list, acc)
	return acc, nil
}

func (c *checkedAccounts) index(name string) int {
	return slices.IndexFunc(c.list, func(a identity.Account) bool { return a.Name == name })
}

// Get implements session.Accounts.
func (c *checkedAccounts) Get(name string) (identity.Account, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	i := c.index(name)
	if i < 0 {
		return identity.Account{}, false
	}
	return c.list[i], true
}

// Policy implements session.Accounts. An unused session lasts as long as a used
// one: facet uses its session only when the page loads, so a shorter timeout
// would log out people who are working.
func (c *checkedAccounts) Policy() identity.Policy {
	p := identity.DefaultPolicy()
	p.SessionTimeout = session.DefaultLifetime
	return p
}

// MaxAccounts implements session.Accounts.
func (c *checkedAccounts) MaxAccounts() int { return session.DefaultMaxSessions }

// Subscribe implements session.Accounts. It tells nothing: the table checks
// the account at every use of a session.
func (c *checkedAccounts) Subscribe(func(identity.Change)) (cancel func()) { return func() {} }

var roles = map[identity.Role]v1.UserRole{
	identity.Administrator: v1.UserRole_USER_ROLE_ADMIN,
	identity.Operator:      v1.UserRole_USER_ROLE_OPERATOR,
	identity.ReadOnly:      v1.UserRole_USER_ROLE_READ_ONLY,
}

// userRole returns the role of the schema, USER_ROLE_UNSPECIFIED for one that
// it does not have.
func userRole(r identity.Role) v1.UserRole { return roles[r] }

// identityRole is the reverse of userRole: "" for USER_ROLE_UNSPECIFIED.
func identityRole(u v1.UserRole) identity.Role {
	for r, v := range roles {
		if v == u {
			return r
		}
	}
	return ""
}
