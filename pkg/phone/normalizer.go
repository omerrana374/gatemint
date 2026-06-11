package phone

// Strategy is a function that normalizes a raw phone number string.
// Returns the normalized number or an error if the number is invalid.
type Strategy func(raw string) (string, error)

// Normalize applies the given strategy to the raw input.
func Normalize(raw string, strategy Strategy) (string, error) {
	if strategy == nil {
		return raw, nil
	}
	return strategy(raw)
}

// None is a no-op normalizer — stores the number exactly as provided.
func None(raw string) (string, error) {
	return raw, nil
}
