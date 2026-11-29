
import os
import sys
import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB
from sklearn.metrics import accuracy_score, classification_report


# ----------------------------------
# PROJECT PATHS
# ----------------------------------

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DATA_PATH = os.path.join(BASE_DIR, "dataset", "spam.csv")
MODEL_DIR = os.path.join(BASE_DIR, "models")

MODEL_PATH = os.path.join(MODEL_DIR, "spam_model.joblib")
VECTORIZER_PATH = os.path.join(MODEL_DIR, "vectorizer.joblib")


# ----------------------------------
# LOAD DATASET
# ----------------------------------

def load_dataset():

    if not os.path.isfile(DATA_PATH):
        raise FileNotFoundError(
            "ERROR: dataset/spam.csv not found. "
            "Place spam.csv inside the dataset folder."
        )

    df = pd.read_csv(DATA_PATH)

    required_columns = {"label", "text"}

    if not required_columns.issubset(df.columns):
        raise ValueError(
            "CSV must contain exactly the required columns: label and text."
        )

    df = df[["label", "text"]].copy()

    df = df.dropna()

    df["label"] = (
        df["label"].astype(str).str.strip().str.lower()
    )

    df["text"] = (
        df["text"].astype(str).str.strip()
    )

    df = df[df["label"].isin(["spam", "ham"])]
    df = df[df["text"] != ""]

    df = df.drop_duplicates(subset=["text", "label"])

    if df.empty:
        raise ValueError("Dataset contains no valid records.")

    if df["label"].nunique() != 2:
        raise ValueError("Dataset must contain both spam and ham labels.")

    counts = df["label"].value_counts()

    if counts.min() < 2:
        raise ValueError(
            "Dataset needs at least 2 examples for spam and ham."
        )

    print("\nDataset loaded successfully.")
    print("Total records:", len(df))
    print("\nLabel distribution:")
    print(counts)

    return df


# ----------------------------------
# TRAIN MODEL
# ----------------------------------

def train_model():

    df = load_dataset()

    X = df["text"]
    y = df["label"]

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.2,
        random_state=42,
        stratify=y
    )

    vectorizer = TfidfVectorizer(
        ngram_range=(1, 2),
        max_features=10000,
        sublinear_tf=True
    )

    X_train_vec = vectorizer.fit_transform(X_train)
    X_test_vec = vectorizer.transform(X_test)

    model = MultinomialNB(alpha=0.35)

    model.fit(X_train_vec, y_train)

    predictions = model.predict(X_test_vec)

    accuracy = accuracy_score(y_test, predictions) * 100

    print("\n--------------------------------")
    print("MAILGUARD AI MODEL RESULTS")
    print("--------------------------------")

    print("Accuracy:", round(accuracy, 2), "%")

    print("\nClassification Report:")
    print(
        classification_report(
            y_test,
            predictions,
            zero_division=0
        )
    )

    # ----------------------------------
    # SAVE MODEL
    # ----------------------------------

    os.makedirs(MODEL_DIR, exist_ok=True)

    joblib.dump(model, MODEL_PATH)
    joblib.dump(vectorizer, VECTORIZER_PATH)

    print("\n--------------------------------")
    print("MODEL TRAINING COMPLETED")
    print("--------------------------------")

    print("Model saved:", MODEL_PATH)
    print("Vectorizer saved:", VECTORIZER_PATH)


# ----------------------------------
# MAIN
# ----------------------------------

if __name__ == "__main__":

    try:
        train_model()

    except Exception as error:
        print("\nTRAINING ERROR:", error)
        sys.exit(1)
