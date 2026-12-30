import pandas as pd

# Load dataset
file_path = "data/PhiUSIIL_Phishing_URL_Dataset.csv"

df = pd.read_csv(file_path)

print("=" * 60)
print("PHISHGUARD DATASET INSPECTION")
print("=" * 60)

# 1. Dataset shape
print("\n1. DATASET SHAPE")
print("-" * 60)
print(f"Rows    : {df.shape[0]}")
print(f"Columns : {df.shape[1]}")

# 2. Column names
print("\n2. COLUMNS")
print("-" * 60)

for i, column in enumerate(df.columns, start=1):
    print(f"{i:2}. {column}")

# 3. Data types
print("\n3. DATA TYPES")
print("-" * 60)
print(df.dtypes)

# 4. Missing values
print("\n4. MISSING VALUES")
print("-" * 60)

missing_values = df.isnull().sum()

missing_values = missing_values[missing_values > 0]

if missing_values.empty:
    print("No missing values found.")
else:
    print(missing_values)

# 5. Duplicate rows
print("\n5. DUPLICATES")
print("-" * 60)

duplicate_count = df.duplicated().sum()

print(f"Duplicate rows: {duplicate_count}")

# 6. Label distribution
print("\n6. LABEL DISTRIBUTION")
print("-" * 60)

print(df["label"].value_counts())

print("\nLabel percentages:")
print(df["label"].value_counts(normalize=True) * 100)

# 7. First five rows
print("\n7. FIRST 5 ROWS")
print("-" * 60)

print(df.head())

# 8. Random sample
print("\n8. RANDOM SAMPLE")
print("-" * 60)

print(df.sample(5, random_state=42)[["URL", "label"]])

print("\n" + "=" * 60)
print("INSPECTION COMPLETE")
print("=" * 60)