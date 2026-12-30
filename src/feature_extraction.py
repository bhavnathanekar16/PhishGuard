import re
from urllib.parse import urlparse


# ---------------------------------------------------------
# SUSPICIOUS URL KEYWORDS
# ---------------------------------------------------------

SUSPICIOUS_WORDS = [
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "secure",
    "security",
    "account",
    "update",
    "confirm",
    "confirmation",
    "password",
    "credential",
    "authenticate",
    "authentication",
    "wallet",
    "payment",
    "billing",
    "invoice",
    "bank",
    "recover",
    "unlock",
    "suspend",
    "limited",
    "alert",
    "urgent"
]


# ---------------------------------------------------------
# KNOWN URL SHORTENERS
# ---------------------------------------------------------

URL_SHORTENERS = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "cutt.ly",
    "rb.gy"
]


# ---------------------------------------------------------
# FEATURE EXTRACTION
# ---------------------------------------------------------

def extract_url_features(url):

    # -----------------------------------------------------
    # BASIC VALIDATION
    # -----------------------------------------------------

    url = url.strip()

    if not url:
        raise ValueError(
            "URL cannot be empty."
        )

    original_url = url

    # -----------------------------------------------------
    # PREPARE URL FOR PARSING
    # -----------------------------------------------------

    parsing_url = url

    if not re.match(
        r"^[a-zA-Z][a-zA-Z0-9+.-]*://",
        parsing_url
    ):
        parsing_url = "http://" + parsing_url

    parsed_url = urlparse(
        parsing_url
    )

    hostname = parsed_url.hostname or ""

    hostname = hostname.lower()

    # -----------------------------------------------------
    # BASIC URL FEATURES
    # -----------------------------------------------------

    url_length = len(
        original_url
    )

    domain_length = len(
        hostname
    )

    # -----------------------------------------------------
    # IP ADDRESS DETECTION
    # -----------------------------------------------------

    ipv4_pattern = (
        r"^(?:\d{1,3}\.){3}\d{1,3}$"
    )

    is_domain_ip = int(
        bool(
            re.match(
                ipv4_pattern,
                hostname
            )
        )
    )

    # -----------------------------------------------------
    # DOMAIN / TLD
    # -----------------------------------------------------

    if is_domain_ip:

        tld = ""

        tld_length = 0

        no_of_subdomains = 0

    else:

        domain_parts = [
            part
            for part in hostname.split(".")
            if part
        ]

        if len(domain_parts) >= 2:

            tld = domain_parts[-1]

            tld_length = len(
                tld
            )

            no_of_subdomains = max(
                len(domain_parts) - 2,
                0
            )

        else:

            tld = ""

            tld_length = 0

            no_of_subdomains = 0

    # -----------------------------------------------------
    # HTTPS
    # -----------------------------------------------------

    is_https = int(
        parsed_url.scheme.lower()
        == "https"
    )

    # -----------------------------------------------------
    # DIGITS
    # -----------------------------------------------------

    no_of_digits = sum(
        char.isdigit()
        for char in original_url
    )

    digit_ratio = (
        no_of_digits / url_length
        if url_length > 0
        else 0
    )

    # -----------------------------------------------------
    # LETTERS
    # -----------------------------------------------------

    no_of_letters = sum(
        char.isalpha()
        for char in original_url
    )

    letter_ratio = (
        no_of_letters / url_length
        if url_length > 0
        else 0
    )

    # -----------------------------------------------------
    # BASIC CHARACTER COUNTS
    # -----------------------------------------------------

    no_of_dots = original_url.count(
        "."
    )

    no_of_hyphens = original_url.count(
        "-"
    )

    no_of_underscores = original_url.count(
        "_"
    )

    no_of_slashes = original_url.count(
        "/"
    )

    no_of_equals = original_url.count(
        "="
    )

    no_of_question_marks = original_url.count(
        "?"
    )

    no_of_ampersands = original_url.count(
        "&"
    )

    no_of_percent = original_url.count(
        "%"
    )

    no_of_at = original_url.count(
        "@"
    )

    no_of_colons = original_url.count(
        ":"
    )

    # -----------------------------------------------------
    # PATH
    # -----------------------------------------------------

    path = parsed_url.path or ""

    path_length = len(
        path
    )

    path_segments = [
        segment
        for segment in path.split("/")
        if segment
    ]

    no_of_path_segments = len(
        path_segments
    )

    # -----------------------------------------------------
    # QUERY
    # -----------------------------------------------------

    query = parsed_url.query or ""

    query_length = len(
        query
    )

    has_query = int(
        len(query) > 0
    )

    # -----------------------------------------------------
    # OBFUSCATION
    # -----------------------------------------------------

    no_of_obfuscated_chars = (
        no_of_percent
        + no_of_at
    )

    has_obfuscation = int(
        no_of_obfuscated_chars > 0
    )

    obfuscation_ratio = (
        no_of_obfuscated_chars / url_length
        if url_length > 0
        else 0
    )

    # -----------------------------------------------------
    # SUSPICIOUS KEYWORDS
    # -----------------------------------------------------

    url_lower = original_url.lower()

    matched_suspicious_words = []

    for word in SUSPICIOUS_WORDS:

        if word in url_lower:

            matched_suspicious_words.append(
                word
            )

    suspicious_word_count = len(
        matched_suspicious_words
    )

    has_suspicious_word = int(
        suspicious_word_count > 0
    )

    # -----------------------------------------------------
    # URL SHORTENER
    # -----------------------------------------------------

    is_shortened_url = int(
        hostname in URL_SHORTENERS
    )

    # -----------------------------------------------------
    # URL LENGTH
    # -----------------------------------------------------

    is_long_url = int(
        url_length > 75
    )

    # -----------------------------------------------------
    # EXCESSIVE SUBDOMAINS
    # -----------------------------------------------------

    has_excessive_subdomains = int(
        no_of_subdomains >= 3
    )

    # -----------------------------------------------------
    # SPECIAL CHARACTER RATIO
    # -----------------------------------------------------

    total_special_chars = (
        no_of_hyphens
        + no_of_underscores
        + no_of_equals
        + no_of_question_marks
        + no_of_ampersands
        + no_of_percent
        + no_of_at
    )

    special_char_ratio = (
        total_special_chars / url_length
        if url_length > 0
        else 0
    )

    # -----------------------------------------------------
    # PORT
    # -----------------------------------------------------

    try:

        has_port = int(
            parsed_url.port is not None
        )

    except ValueError:

        has_port = 0

    # -----------------------------------------------------
    # RETURN FEATURES
    # -----------------------------------------------------

    features = {

        "URLLength":
            url_length,

        "DomainLength":
            domain_length,

        "IsDomainIP":
            is_domain_ip,

        "TLD":
            tld,

        "TLDLength":
            tld_length,

        "NoOfSubDomain":
            no_of_subdomains,

        "IsHTTPS":
            is_https,

        "NoOfDigits":
            no_of_digits,

        "DigitRatio":
            digit_ratio,

        "NoOfLetters":
            no_of_letters,

        "LetterRatio":
            letter_ratio,

        "NoOfDots":
            no_of_dots,

        "NoOfHyphens":
            no_of_hyphens,

        "NoOfUnderscores":
            no_of_underscores,

        "NoOfSlashes":
            no_of_slashes,

        "NoOfEquals":
            no_of_equals,

        "NoOfQuestionMarks":
            no_of_question_marks,

        "NoOfAmpersands":
            no_of_ampersands,

        "NoOfPercent":
            no_of_percent,

        "NoOfAt":
            no_of_at,

        "NoOfColons":
            no_of_colons,

        "PathLength":
            path_length,

        "NoOfPathSegments":
            no_of_path_segments,

        "QueryLength":
            query_length,

        "HasQuery":
            has_query,

        "HasObfuscation":
            has_obfuscation,

        "NoOfObfuscatedChars":
            no_of_obfuscated_chars,

        "ObfuscationRatio":
            obfuscation_ratio,

        "SuspiciousWordCount":
            suspicious_word_count,

        "HasSuspiciousWord":
            has_suspicious_word,

        "IsShortenedURL":
            is_shortened_url,

        "IsLongURL":
            is_long_url,

        "HasExcessiveSubdomains":
            has_excessive_subdomains,

        "SpecialCharRatio":
            special_char_ratio,

        "HasPort":
            has_port,

        # -------------------------------------------------
        # EXPLANATION-ONLY INFORMATION
        # -------------------------------------------------

        "MatchedSuspiciousWords":
            matched_suspicious_words
    }

    return features


# ---------------------------------------------------------
# SIMPLE TEST
# ---------------------------------------------------------

if __name__ == "__main__":

    test_url = (
        "https://secure-login-example.com/"
        "account/verify?id=12345"
    )

    print("=" * 70)
    print("PHISHGUARD FEATURE EXTRACTION TEST")
    print("=" * 70)

    features = extract_url_features(
        test_url
    )

    print("\nURL:")
    print(test_url)

    print("\nMatched suspicious words:")

    for word in features[
        "MatchedSuspiciousWords"
    ]:

        print(
            "-",
            word
        )

    print("\nSuspicious word count:")

    print(
        features[
            "SuspiciousWordCount"
        ]
    )

    print("\nFeature extraction complete.")