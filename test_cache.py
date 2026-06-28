from feat_all import fetch_all_features

print("First call (cold — fetches live):")
fetch_all_features("google.com", verbose=True)

print("\nSecond call (should be instant cache hit):")
fetch_all_features("google.com", verbose=True)

print("\nDifferent domain (cold again):")
fetch_all_features("github.com", verbose=True)
