import os
import sys

import joblib
import pandas as pd
import matplotlib.pyplot as plt


# ============================================================
# PATH SETUP
# ============================================================

BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

MODEL_PATH = os.path.join(
    BASE_DIR,
    "models",
    "phishguard_model.joblib"
)

DATA_PATH = os.path.join(
    BASE_DIR,
    "data",
    "phishguard_training_data.csv"
)

OUTPUT_IMAGE = os.path.join(
    BASE_DIR,
    "models",
    "feature_importance.png"
)

OUTPUT_CSV = os.path.join(
    BASE_DIR,
    "models",
    "feature_importance.csv"
)


# ============================================================
# MAIN
# ============================================================

if __name__ == "__main__":

    print("=" * 70)
    print("PHISHGUARD FEATURE IMPORTANCE ANALYSIS")
    print("=" * 70)

    # --------------------------------------------------------
    # Load trained model
    # --------------------------------------------------------

    print("\nLoading trained model...")

    pipeline = joblib.load(MODEL_PATH)

    print("Model loaded successfully.")

    # --------------------------------------------------------
    # Load training data
    # --------------------------------------------------------

    print("\nLoading training data...")

    data = pd.read_csv(DATA_PATH)

    print(f"Training data shape: {data.shape}")

    # --------------------------------------------------------
    # Get preprocessing and model steps
    # --------------------------------------------------------

    preprocessor = pipeline.named_steps["preprocessor"]
    model = pipeline.named_steps["model"]

    print("\nModel steps found:")
    print("- Preprocessor:", type(preprocessor).__name__)
    print("- Model:", type(model).__name__)

    # --------------------------------------------------------
    # Get transformed feature names
    # --------------------------------------------------------

    print("\nExtracting feature names...")

    feature_names = preprocessor.get_feature_names_out()

    coefficients = model.coef_[0]

    print(f"Total transformed features: {len(feature_names)}")

    # --------------------------------------------------------
    # Create feature importance dataframe
    # --------------------------------------------------------

    importance_df = pd.DataFrame({
        "feature": feature_names,
        "coefficient": coefficients,
        "importance": abs(coefficients)
    })

    # Sort by absolute importance
    importance_df = importance_df.sort_values(
        by="importance",
        ascending=False
    )

    # --------------------------------------------------------
    # Save complete feature importance data
    # --------------------------------------------------------

    importance_df.to_csv(
        OUTPUT_CSV,
        index=False
    )

    print("\nFeature importance CSV saved:")
    print(OUTPUT_CSV)

    # --------------------------------------------------------
    # Display top 20 features
    # --------------------------------------------------------

    top_features = importance_df.head(20).copy()

    print("\n" + "=" * 70)
    print("TOP 20 MOST IMPORTANT FEATURES")
    print("=" * 70)

    for index, row in top_features.iterrows():

        direction = (
            "PHISHING"
            if row["coefficient"] < 0
            else "LEGITIMATE"
        )

        print(
            f"{row['feature']:<45} "
            f"{row['coefficient']:>10.4f}   "
            f"{direction}"
        )

    # --------------------------------------------------------
    # Create visualization
    # --------------------------------------------------------

    print("\nCreating feature importance chart...")

    plot_data = top_features.sort_values(
        by="importance",
        ascending=True
    )

    plt.figure(figsize=(12, 8))

    plt.barh(
        plot_data["feature"],
        plot_data["importance"]
    )

    plt.xlabel("Absolute Logistic Regression Coefficient")
    plt.ylabel("Feature")
    plt.title("PhishGuard - Top 20 Feature Importance")

    plt.tight_layout()

    plt.savefig(
        OUTPUT_IMAGE,
        dpi=300,
        bbox_inches="tight"
    )

    plt.close()

    print("Feature importance chart saved:")
    print(OUTPUT_IMAGE)

    # --------------------------------------------------------
    # Finished
    # --------------------------------------------------------

    print("\n" + "=" * 70)
    print("FEATURE IMPORTANCE ANALYSIS COMPLETED")
    print("=" * 70)