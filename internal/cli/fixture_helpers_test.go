package cli

import (
	"github.com/alvinneal/Thrianta/internal/platform"
	"github.com/alvinneal/Thrianta/internal/testfixture"
)

func resolverFor(fx *testfixture.Fixture) platform.PathResolver {
	return platform.NewResolver(fx.OS, fx.Env)
}
