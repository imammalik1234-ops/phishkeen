# ----------------------------
# Import necessary libraries
# ----------------------------
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix

import joblib  # added for saving model and vectorizer

# ---------------------------------------------
# Load all datasets
# ---------------------------------------------
csv_files = [
    "CEAS_08.CSV",
    "Enron.csv",
    "Ling.csv",
    "Nazario.csv",
    "Nigerian_Fraud.csv",
    "phishing_email.csv",
    "SpamAssasin.csv",
]

dfs = []
for file in csv_files:
    dfs.append(pd.read_csv(file, encoding="latin1"))

data = pd.concat(dfs, ignore_index=True)

# ---------------------------------------------
# Standardize column names
# ---------------------------------------------
data = data.rename(columns={
    "Email Text": "text",
    "email": "text",
    "body": "text",
    "Label": "label",
    "Category": "label"
})
data = data.dropna(subset=["text", "label"])
data["label"] = data["label"].astype(int)

# ---------------------------------------------
# Train-test split
# ---------------------------------------------
X_train, X_test, y_train, y_test = train_test_split(
    data["text"],
    data["label"],
    test_size=0.2,
    random_state=42
)

# ---------------------------------------------
# TF-IDF vectorization
# ---------------------------------------------
vectorizer = TfidfVectorizer(stop_words="english")
X_train_vec = vectorizer.fit_transform(X_train)
X_test_vec = vectorizer.transform(X_test)

# ---------------------------------------------
# Train logistic regression model
# ---------------------------------------------
model = LogisticRegression(max_iter=2000)
model.fit(X_train_vec, y_train)

# ---------------------------------------------
# Save the trained model and vectorizer
# ---------------------------------------------
joblib.dump(model, "phishing_model.pkl")
joblib.dump(vectorizer, "vectorizer.pkl")
print("Model saved as phishing_model.pkl")
print("Vectorizer saved as vectorizer.pkl")

# ---------------------------------------------
# Predictions and metrics
# ---------------------------------------------
y_pred = model.predict(X_test_vec)

print("\n=== Logistic Regression ===")
print(f"Accuracy:   {accuracy_score(y_test, y_pred):.4f}")
print(f"Precision:  {precision_score(y_test, y_pred):.4f}")
print(f"Recall:     {recall_score(y_test, y_pred):.4f}")
print(f"F1 Score:   {f1_score(y_test, y_pred):.4f}")

# ---------------------------------------------
# Label distribution graph
# ---------------------------------------------
counts = data["label"].value_counts().sort_index()
counts = counts.reindex([0, 1], fill_value=0)

plt.figure(figsize=(6, 5))
sns.barplot(x=counts.index.astype(str), y=counts.values)
plt.xlabel("Label (0 = Legit, 1 = Phish)")
plt.ylabel("Count")
plt.title("Label Distribution")
for i, v in enumerate(counts.values):
    plt.text(i, v + 0.01 * v, str(v), ha="center")
plt.tight_layout()
plt.show()

# ---------------------------------------------
# Confusion matrix
# ---------------------------------------------
cm = confusion_matrix(y_test, y_pred)
plt.figure(figsize=(6, 4))
sns.heatmap(cm, annot=True, cmap="Blues", fmt="d")
plt.title("Confusion Matrix")
plt.xlabel("Predicted")
plt.ylabel("True")
plt.show()
import joblib

# Save the trained model and vectorizer
joblib.dump(model, "phishing_model.pkl")
joblib.dump(vectorizer, "vectorizer.pkl")
print("Model saved as phishing_model.pkl")
print("Vectorizer saved as vectorizer.pkl")

