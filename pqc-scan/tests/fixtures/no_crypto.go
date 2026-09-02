// Fixture: a Go file whose call sites look like the table's without being it.

package clean

type sha1 struct{}

func (s sha1) New() string { return "not the standard library" }

func lookalikes() {
	local := sha1{}
	_ = local.New()
}
