from feature_extraction import extract_url_features


test_urls = [
    "https://www.google.com",
    "https://example.com/login",
    "http://192.168.1.1/login",
    "https://secure-login-example.com/account/verify?id=12345"
]


for url in test_urls:

    print("\n" + "=" * 60)
    print("URL:", url)
    print("=" * 60)

    features = extract_url_features(url)

    for name, value in features.items():
        print(f"{name:30}: {value}")