import pandas as pd
from feature_extraction import extract_url_features


# ---------------------------------------------------------
# 1. Load prepared dataset
# ---------------------------------------------------------
input_file = "data/phishguard_url_features.csv"

df = pd.read_csv(input_file)

print("=" * 70)
print("PHISHGUARD FEATURE VALIDATION")
print("=" * 70)

print("\nDataset shape:", df.shape)


# ---------------------------------------------------------
# 2. Select a few URLs for validation
# ---------------------------------------------------------
sample_df = df.sample(
    n=10,
    random_state=42
).reset_index(drop=True)


# ---------------------------------------------------------
# 3. Features we want to compare
# ---------------------------------------------------------
feature_columns = [
    "URLLength",
    "DomainLength",
    "IsDomainIP",
    "TLD",
    "TLDLength",
    "NoOfSubDomain",
    "HasObfuscation",
    "NoOfObfuscatedChar",
    "ObfuscationRatio",
    "NoOfLettersInURL",
    "LetterRatioInURL",
    "NoOfDegitsInURL",
    "DegitRatioInURL",
    "NoOfEqualsInURL",
    "NoOfQMarkInURL",
    "NoOfAmpersandInURL",
    "NoOfOtherSpecialCharsInURL",
    "SpacialCharRatioInURL",
    "IsHTTPS"
]


# ---------------------------------------------------------
# 4. Compare dataset vs extractor
# ---------------------------------------------------------
total_comparisons = 0
total_matches = 0

print("\nChecking 10 random URLs...\n")


for index, row in sample_df.iterrows():

    url = row["URL"]

    print("-" * 70)
    print("URL:", url)

    try:
        extracted = extract_url_features(url)

    except Exception as error:
        print("ERROR:", error)
        continue

    for feature in feature_columns:

        dataset_value = row[feature]
        extracted_value = extracted[feature]

        # Convert numeric values to floats for comparison.
        if feature != "TLD":
            try:
                dataset_value = float(dataset_value)
                extracted_value = float(extracted_value)

                # Small tolerance for decimal features.
                match = abs(
                    dataset_value - extracted_value
                ) < 0.000001

            except (ValueError, TypeError):
                match = dataset_value == extracted_value

        else:
            dataset_value = str(dataset_value)
            extracted_value = str(extracted_value)

            match = dataset_value == extracted_value

        total_comparisons += 1

        if match:
            total_matches += 1

        status = "MATCH" if match else "DIFFERENT"

        print(
            f"{feature:30} "
            f"Dataset={dataset_value!s:15} "
            f"Extracted={extracted_value!s:15} "
            f"{status}"
        )


# ---------------------------------------------------------
# 5. Overall result
# ---------------------------------------------------------
print("\n" + "=" * 70)
print("VALIDATION SUMMARY")
print("=" * 70)

print("\nTotal comparisons :", total_comparisons)
print("Matching values   :", total_matches)
print(
    "Different values  :",
    total_comparisons - total_matches
)

if total_comparisons > 0:

    match_percentage = (
        total_matches / total_comparisons
    ) * 100

    print(
        f"Match percentage  : {match_percentage:.2f}%"
    )

print("\n" + "=" * 70)
print("VALIDATION COMPLETE")
print("=" * 70)
