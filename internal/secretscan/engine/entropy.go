package engine

import "math"

func shannonEntropy(s string) float64 {
	if s == "" {
		return 0
	}
	var counts [256]int
	n := 0
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
		n++
	}
	entropy := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		freq := float64(c) / float64(n)
		entropy -= freq * math.Log2(freq)
	}
	return entropy
}
