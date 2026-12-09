package chat

// recentIDs remembers the last few frame ids, so frames replayed after a resume are dropped.
type recentIDs struct {
	limit int
	order []string
	set   map[string]struct{}
}

func newRecentIDs(limit int) *recentIDs {
	return &recentIDs{limit: limit, set: make(map[string]struct{}, limit)}
}

// add records id and reports whether it is new.
func (r *recentIDs) add(id string) bool {
	if _, ok := r.set[id]; ok {
		return false
	}
	if len(r.order) == r.limit {
		delete(r.set, r.order[0])
		r.order = r.order[1:]
	}
	r.order = append(r.order, id)
	r.set[id] = struct{}{}
	return true
}
