import pandas as pd
import sys
import os

# ---------------------------------------------------------
# Allow Python to find feature_extraction.py
# ---------------------------------------------------------
sys.path.append(
    os.path.dirname(os.path.abspath(__file__))
)

from feature_extraction import extract_url_features


# ---------------------------------------------------------
# File paths
# ---------------------------------------------------------
input_file = "data/PhiUSIIL_Phishing_URL_Dataset.csv"

output_file = "data/phishguard_training_data.csv"


# ---------------------------------------------------------
# Load original dataset
# ---------------------------------------------------------
print("=" * 70)
print("PHISHGUARD TRAINING DATA CREATION")
print("=" * 70)

print("\nLoading original dataset...")

df = pd.read_csv(input_file)

print("Original dataset shape:", df.shape)


# ---------------------------------------------------------
# Keep only URL and label
# ---------------------------------------------------------
df = df[["URL", "label"]].copy()

# Remove missing URLs
df = df.dropna(subset=["URL"])

# Remove duplicate URLs
df = df.drop_duplicates(subset=["URL"])

print("After cleaning:", df.shape)


# ---------------------------------------------------------
# Extract features
# ---------------------------------------------------------
print("\nExtracting URL features...")
print("This may take a little time for 235k URLs.\n")


feature_rows = []

total = len(df)

for index, url in enumerate(df["URL"]):

    try:
        features = extract_url_features(str(url))

        feature_rows.append(features)

    except Exception as error:

        print(
            f"Skipping URL at row {index}: {error}"
        )

        feature_rows.append(None)

    # Progress every 10,000 URLs
    if (index + 1) % 10000 == 0:

        print(
            f"Processed {index + 1:,} / {total:,} URLs"
        )


# ---------------------------------------------------------
# Convert extracted features to DataFrame
# ---------------------------------------------------------
features_df = pd.DataFrame(feature_rows)


# ---------------------------------------------------------
# Add labels
# ---------------------------------------------------------
features_df["label"] = df["label"].values


# ---------------------------------------------------------
# Remove rows where extraction failed
# ---------------------------------------------------------
before = len(features_df)

features_df = features_df.dropna()

after = len(features_df)

if before != after:

    print(
        f"\nRemoved {before - after:,} rows "
        "because feature extraction failed."
    )


# ---------------------------------------------------------
# Save training dataset
# ---------------------------------------------------------
features_df.to_csv(
    output_file,
    index=False
)


# ---------------------------------------------------------
# Display information
# ---------------------------------------------------------
print("\n" + "=" * 70)
print("TRAINING DATA CREATED")
print("=" * 70)

print("\nFinal shape:", features_df.shape)

print("\nFeatures:")

for number, column in enumerate(
    features_df.columns,
    start=1
):

    print(
        f"{number:2}. {column}"
    )


print("\nLabel distribution:")

print(
    features_df["label"].value_counts()
)


print("\nSaved to:")

print(output_file)

print("\n" + "=" * 70)
print("DONE")
print("=" * 70)
