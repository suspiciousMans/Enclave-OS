package fleet

import "net/http"

// AdminSSO is filled in by the single sign-on feature.
type AdminSSO struct{}

func (*AdminSSO) session(*http.Request) string                { return "" }
func (*AdminSSO) login(http.ResponseWriter, *http.Request)    {}
func (*AdminSSO) callback(http.ResponseWriter, *http.Request) {}
func (*AdminSSO) logout(http.ResponseWriter, *http.Request)   {}
