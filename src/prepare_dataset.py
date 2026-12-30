import pandas as pd

# --------------------------------------------------
# 1. Load original dataset
# --------------------------------------------------

input_file = "data/PhiUSIIL_Phishing_URL_Dataset.csv"

df = pd.read_csv(input_file)

print("=" * 60)
print("PHISHGUARD DATA PREPARATION")
print("=" * 60)

print(f"\nOriginal dataset shape: {df.shape}")


# --------------------------------------------------
# 2. Select URL-based features
# --------------------------------------------------

url_features = [
    "URL",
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
    "IsHTTPS",
    "label"
]


# --------------------------------------------------
# 3. Create clean dataset
# --------------------------------------------------

clean_df = df[url_features].copy()


# --------------------------------------------------
# 4. Remove missing values
# --------------------------------------------------

before = len(clean_df)

clean_df = clean_df.dropna()

after = len(clean_df)

print(f"\nRows before removing missing values: {before}")
print(f"Rows after removing missing values : {after}")


# --------------------------------------------------
# 5. Remove duplicate URLs
# --------------------------------------------------

before = len(clean_df)

clean_df = clean_df.drop_duplicates(subset=["URL"])

after = len(clean_df)

print(f"\nRows before duplicate URL removal: {before}")
print(f"Rows after duplicate URL removal : {after}")


# --------------------------------------------------
# 6. Save prepared dataset
# --------------------------------------------------

output_file = "data/phishguard_url_features.csv"

clean_df.to_csv(output_file, index=False)


# --------------------------------------------------
# 7. Display selected features
# --------------------------------------------------

print("\nSelected features:")

for i, column in enumerate(clean_df.columns, start=1):
    print(f"{i:2}. {column}")


# --------------------------------------------------
# 8. Final information
# --------------------------------------------------

print(f"\nFinal dataset shape: {clean_df.shape}")

print("\nLabel distribution:")
print(clean_df["label"].value_counts())

print("\nSaved to:")
print(output_file)

print("\n" + "=" * 60)
print("DATA PREPARATION COMPLETE")
print("=" * 60)