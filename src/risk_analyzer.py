import os
import sys
import joblib

from feature_extraction import extract_url_features


# ============================================================
# PATHS
# ============================================================

BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

MODEL_PATH = os.path.join(
    BASE_DIR,
    "models",
    "phishguard_model.joblib"
)


# ============================================================
# LOAD MODEL
# ============================================================

model = joblib.load(MODEL_PATH)


# ============================================================
# RISK LEVEL
# ============================================================

def get_risk_level(risk_score):
    if risk_score < 30:
        return "LOW RISK"

    if risk_score < 60:
        return "MEDIUM RISK"

    if risk_score < 80:
        return "HIGH RISK"

    return "CRITICAL RISK"


# ============================================================
# ANALYZE URL
# ============================================================

def analyze_url(url):

    # --------------------------------------------------------
    # Extract URL features
    # --------------------------------------------------------

    features = extract_url_features(url)

    matched_words = features.get(
        "MatchedSuspiciousWords",
        []
    )

    # This field is only used for explanations.
    # It is not part of the ML model input.
    model_features = features.copy()

    model_features.pop(
        "MatchedSuspiciousWords",
        None
    )

    # --------------------------------------------------------
    # Convert features into model input
    # --------------------------------------------------------

    feature_columns = list(model_features.keys())

    input_data = [
        [
            model_features[column]
            for column in feature_columns
        ]
    ]

    # Create a dataframe using the same feature names
    # expected by the trained pipeline.
    import pandas as pd

    input_df = pd.DataFrame(
        input_data,
        columns=feature_columns
    )

    # --------------------------------------------------------
    # ML prediction
    # --------------------------------------------------------

    probabilities = model.predict_proba(
        input_df
    )[0]

    classes = list(model.classes_)

    phishing_probability = 0.0
    legitimate_probability = 0.0

    for class_value, probability in zip(
        classes,
        probabilities
    ):
        if class_value == 0:
            phishing_probability = float(probability)

        elif class_value == 1:
            legitimate_probability = float(probability)

    # --------------------------------------------------------
    # ML risk score
    # --------------------------------------------------------

    ml_score = phishing_probability * 100


    # ========================================================
    # SECURITY RULES
    # ========================================================

    rule_score = 0

    reasons = []

    security_indicators = []


    # --------------------------------------------------------
    # IP address
    # --------------------------------------------------------

    if features["IsDomainIP"] == 1:

        rule_score += 25

        reasons.append(
            "The URL uses an IP address instead of a domain name."
        )

        security_indicators.append({
            "name": "IP Address",
            "status": "warning",
            "value": "Detected"
        })


    # --------------------------------------------------------
    # HTTPS
    # --------------------------------------------------------

    if features["IsHTTPS"] == 0:

        rule_score += 12

        reasons.append(
            "The URL does not use HTTPS."
        )

        security_indicators.append({
            "name": "HTTPS",
            "status": "warning",
            "value": "Not secure"
        })

    else:

        security_indicators.append({
            "name": "HTTPS",
            "status": "safe",
            "value": "Enabled"
        })


    # --------------------------------------------------------
    # Suspicious words
    # --------------------------------------------------------

    if matched_words:

        suspicious_score = min(
            len(matched_words) * 8,
            24
        )

        rule_score += suspicious_score

        words_text = ", ".join(
            matched_words
        )

        reasons.append(
            f"Suspicious security-related words detected: {words_text}."
        )

        security_indicators.append({
            "name": "Suspicious Words",
            "status": "warning",
            "value": words_text
        })

    else:

        security_indicators.append({
            "name": "Suspicious Words",
            "status": "safe",
            "value": "None detected"
        })


    # --------------------------------------------------------
    # URL length
    # --------------------------------------------------------

    if features["URLLength"] > 100:

        rule_score += 12

        reasons.append(
            "The URL is unusually long."
        )

        security_indicators.append({
            "name": "URL Length",
            "status": "warning",
            "value": f'{features["URLLength"]} characters'
        })

    elif features["URLLength"] > 75:

        rule_score += 7

        reasons.append(
            "The URL is longer than usual."
        )

        security_indicators.append({
            "name": "URL Length",
            "status": "warning",
            "value": f'{features["URLLength"]} characters'
        })

    else:

        security_indicators.append({
            "name": "URL Length",
            "status": "safe",
            "value": f'{features["URLLength"]} characters'
        })


    # --------------------------------------------------------
    # Subdomains
    # --------------------------------------------------------

    if features["NoOfSubDomain"] >= 3:

        rule_score += 12

        reasons.append(
            "The URL contains an excessive number of subdomains."
        )

        security_indicators.append({
            "name": "Subdomains",
            "status": "warning",
            "value": str(features["NoOfSubDomain"])
        })

    else:

        security_indicators.append({
            "name": "Subdomains",
            "status": "safe",
            "value": str(features["NoOfSubDomain"])
        })


    # --------------------------------------------------------
    # URL shortener
    # --------------------------------------------------------

    if features["IsShortenedURL"] == 1:

        rule_score += 15

        reasons.append(
            "The URL uses a known URL shortening service."
        )

        security_indicators.append({
            "name": "URL Shortener",
            "status": "warning",
            "value": "Detected"
        })

    else:

        security_indicators.append({
            "name": "URL Shortener",
            "status": "safe",
            "value": "Not detected"
        })


    # --------------------------------------------------------
    # Obfuscation
    # --------------------------------------------------------

    if features["HasObfuscation"] == 1:

        rule_score += 15

        reasons.append(
            "The URL contains potentially obfuscated characters."
        )

        security_indicators.append({
            "name": "Obfuscation",
            "status": "warning",
            "value": "Detected"
        })

    else:

        security_indicators.append({
            "name": "Obfuscation",
            "status": "safe",
            "value": "Not detected"
        })


    # --------------------------------------------------------
    # Port
    # --------------------------------------------------------

    if features["HasPort"] == 1:

        rule_score += 8

        reasons.append(
            "The URL uses a non-standard port."
        )

        security_indicators.append({
            "name": "Port",
            "status": "warning",
            "value": "Detected"
        })

    else:

        security_indicators.append({
            "name": "Port",
            "status": "safe",
            "value": "Standard"
        })


    # --------------------------------------------------------
    # Special characters
    # --------------------------------------------------------

    if features["SpecialCharRatio"] > 0.15:

        rule_score += 10

        reasons.append(
            "The URL contains a high proportion of special characters."
        )

        security_indicators.append({
            "name": "Special Characters",
            "status": "warning",
            "value": f'{features["SpecialCharRatio"]:.2f}'
        })

    else:

        security_indicators.append({
            "name": "Special Characters",
            "status": "safe",
            "value": f'{features["SpecialCharRatio"]:.2f}'
        })


    # --------------------------------------------------------
    # Long query
    # --------------------------------------------------------

    if (
        features["HasQuery"] == 1
        and features["QueryLength"] > 80
    ):

        rule_score += 8

        reasons.append(
            "The URL contains a long query string."
        )

        security_indicators.append({
            "name": "Query String",
            "status": "warning",
            "value": f'{features["QueryLength"]} characters'
        })

    else:

        security_indicators.append({
            "name": "Query String",
            "status": "safe",
            "value": f'{features["QueryLength"]} characters'
        })


    # ========================================================
    # FINAL RISK SCORE
    # ========================================================

    rule_score = min(
        rule_score,
        100
    )

    risk_score = (
        0.75 * ml_score
        + 0.25 * rule_score
    )

    risk_score = max(
        0,
        min(
            risk_score,
            100
        )
    )

    risk_score = round(
        risk_score,
        2
    )


    # ========================================================
    # RISK LEVEL
    # ========================================================

    risk_level = get_risk_level(
        risk_score
    )


    # ========================================================
    # DEFAULT REASON
    # ========================================================

    if not reasons:

        reasons.append(
            "No major URL-based security indicators detected."
        )


    # ========================================================
    # RESULT
    # ========================================================

    return {
        "url": url,

        "risk_score": risk_score,

        "risk_level": risk_level,

        "phishing_probability": round(
            phishing_probability,
            4
        ),

        "legitimate_probability": round(
            legitimate_probability,
            4
        ),

        "reasons": reasons,

        "security_indicators": security_indicators,

        "features": features
    }


# ============================================================
# TEST
# ============================================================

if __name__ == "__main__":

    test_urls = [
        "https://www.google.com",
        "https://example.com",
        "http://192.168.1.25/login/verify",
        "https://secure-login-example.com/account/verify?id=12345"
    ]

    print("=" * 70)
    print("PHISHGUARD RISK ANALYZER")
    print("=" * 70)

    for test_url in test_urls:

        result = analyze_url(
            test_url
        )

        print("\n" + "-" * 70)

        print(
            f"URL: {result['url']}"
        )

        print(
            f"Risk Score: {result['risk_score']}"
        )

        print(
            f"Risk Level: {result['risk_level']}"
        )

        print(
            f"Phishing Probability: "
            f"{result['phishing_probability']}"
        )

        print(
            f"Legitimate Probability: "
            f"{result['legitimate_probability']}"
        )

        print("\nReasons:")

        for reason in result["reasons"]:

            print(
                f"- {reason}"
            )

        print("\nSecurity Indicators:")

        for indicator in result[
            "security_indicators"
        ]:

            print(
                f"- {indicator['name']}: "
                f"{indicator['value']}"
            )

    print("\n" + "=" * 70)