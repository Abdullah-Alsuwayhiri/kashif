"""A toy plugin for the tests. Prints, and then fails."""

print('the-marker-it-printed')
raise ValueError('and-the-marker-of-its-error')
