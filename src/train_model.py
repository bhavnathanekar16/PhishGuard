import os
import sys

import joblib
import matplotlib.pyplot as plt
import pandas as pd

from sklearn.compose import ColumnTransformer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    ConfusionMatrixDisplay,
    precision_score,
    recall_score,
    f1_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler


# ---------------------------------------------------------
# PATH SETUP
# ---------------------------------------------------------

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

DATA_FILE = os.path.join(
    BASE_DIR,
    "data",
    "phishguard_training_data.csv"
)

MODEL_DIR = os.path.join(
    BASE_DIR,
    "models"
)

MODEL_FILE = os.path.join(
    MODEL_DIR,
    "phishguard_model.joblib"
)

os.makedirs(MODEL_DIR, exist_ok=True)


# ---------------------------------------------------------
# LOAD DATASET
# ---------------------------------------------------------

print("=" * 70)
print("PHISHGUARD ML MODEL TRAINING")
print("=" * 70)

print("\nLoading training data...")

df = pd.read_csv(DATA_FILE)

print("Dataset shape:", df.shape)


# ---------------------------------------------------------
# SEPARATE FEATURES AND LABEL
# ---------------------------------------------------------

X = df.drop(columns=["label"])
y = df["label"]

print("\nFeatures:", X.shape[1])
print("Samples:", X.shape[0])

print("\nLabel distribution:")
print(y.value_counts())


# ---------------------------------------------------------
# IDENTIFY FEATURE TYPES
# ---------------------------------------------------------

categorical_features = [
    "TLD"
]

numerical_features = [
    column
    for column in X.columns
    if column not in categorical_features
]

print("\nCategorical features:")
print(categorical_features)

print("\nNumerical features:")
print(numerical_features)


# ---------------------------------------------------------
# TRAIN / TEST SPLIT
# ---------------------------------------------------------

print("\nSplitting dataset...")

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

print("Training samples:", len(X_train))
print("Testing samples:", len(X_test))


# ---------------------------------------------------------
# PREPROCESSING
# ---------------------------------------------------------

preprocessor = ColumnTransformer(
    transformers=[
        (
            "numerical",
            StandardScaler(),
            numerical_features
        ),
        (
            "categorical",
            OneHotEncoder(
                handle_unknown="ignore"
            ),
            categorical_features
        )
    ]
)


# ---------------------------------------------------------
# MODEL
# ---------------------------------------------------------

model = LogisticRegression(
    max_iter=1000,
    class_weight="balanced",
    random_state=42
)


# ---------------------------------------------------------
# COMPLETE PIPELINE
# ---------------------------------------------------------

pipeline = Pipeline(
    steps=[
        (
            "preprocessor",
            preprocessor
        ),
        (
            "model",
            model
        )
    ]
)


# ---------------------------------------------------------
# TRAIN
# ---------------------------------------------------------

print("\nTraining Logistic Regression model...")
print("This may take a little time.\n")

pipeline.fit(
    X_train,
    y_train
)

print("Training completed successfully!")


# ---------------------------------------------------------
# PREDICTIONS
# ---------------------------------------------------------

print("\nGenerating predictions...")

y_pred = pipeline.predict(X_test)

y_probability = pipeline.predict_proba(X_test)[:, 1]


# ---------------------------------------------------------
# EVALUATION
# ---------------------------------------------------------

accuracy = accuracy_score(
    y_test,
    y_pred
)

precision = precision_score(
    y_test,
    y_pred,
    zero_division=0
)

recall = recall_score(
    y_test,
    y_pred,
    zero_division=0
)

f1 = f1_score(
    y_test,
    y_pred,
    zero_division=0
)

roc_auc = roc_auc_score(
    y_test,
    y_probability
)


print("\n" + "=" * 70)
print("MODEL EVALUATION")
print("=" * 70)

print(f"\nAccuracy : {accuracy:.4f}")
print(f"Precision: {precision:.4f}")
print(f"Recall   : {recall:.4f}")
print(f"F1 Score : {f1:.4f}")
print(f"ROC-AUC  : {roc_auc:.4f}")


# ---------------------------------------------------------
# CLASSIFICATION REPORT
# ---------------------------------------------------------

print("\nClassification Report:")
print(
    classification_report(
        y_test,
        y_pred,
        target_names=[
            "Phishing",
            "Legitimate"
        ],
        zero_division=0
    )
)


# ---------------------------------------------------------
# CONFUSION MATRIX
# ---------------------------------------------------------

cm = confusion_matrix(
    y_test,
    y_pred
)

print("Confusion Matrix:")
print(cm)


# ---------------------------------------------------------
# SAVE CONFUSION MATRIX IMAGE
# ---------------------------------------------------------

display = ConfusionMatrixDisplay(
    confusion_matrix=cm,
    display_labels=[
        "Phishing",
        "Legitimate"
    ]
)

display.plot()

plt.title("PhishGuard - Confusion Matrix")
plt.tight_layout()

confusion_matrix_file = os.path.join(
    MODEL_DIR,
    "confusion_matrix.png"
)

plt.savefig(
    confusion_matrix_file,
    dpi=150
)

plt.close()

print("\nConfusion matrix saved to:")
print(confusion_matrix_file)


# ---------------------------------------------------------
# SAVE MODEL
# ---------------------------------------------------------

joblib.dump(
    pipeline,
    MODEL_FILE
)

print("\nModel saved to:")
print(MODEL_FILE)


# ---------------------------------------------------------
# FINAL MESSAGE
# ---------------------------------------------------------

print("\n" + "=" * 70)
print("MODEL TRAINING COMPLETE")
print("=" * 70)