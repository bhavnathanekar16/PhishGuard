from ucimlrepo import fetch_ucirepo

# Fetch PhiUSIIL dataset from UCI
dataset = fetch_ucirepo(id=967)

# Get the complete feature data
X = dataset.data.features

# Get the target column
y = dataset.data.targets

# Combine features and target
data = X.copy()
data["label"] = y.iloc[:, 0]

# Save locally
data.to_csv(
    "data/PhiUSIIL_Phishing_URL_Dataset.csv",
    index=False
)

print("Dataset downloaded successfully!")
print("Shape:", data.shape)
print("\nColumns:")
print(data.columns.tolist())