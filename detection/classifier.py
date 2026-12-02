
import joblib
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parents[1]
MODEL_PATH = PROJECT_DIR / "models" / "scam_model.pkl"

if not MODEL_PATH.exists():
    raise FileNotFoundError(
        f"Trained model not found: {MODEL_PATH}. "
        "Run python training/train_model.py first."
    )

model = joblib.load(MODEL_PATH)


def classify_message(message: str):
    """
    Classify a message as ham or spam.
    Return prediction, confidence and useful explanation.
    """

    message = message.strip()

    if not message:
        raise ValueError("Message cannot be empty")

    # Get model prediction
    prediction = model.predict([message])[0]

    # Get class probabilities
    probabilities = model.predict_proba([message])[0]
    classes = model.classes_

    probability_map = {
        label: float(probability)
        for label, probability in zip(classes, probabilities)
    }

    confidence = probability_map[prediction]

    spam_confidence = probability_map.get("spam", 0.0)
    ham_confidence = probability_map.get("ham", 0.0)

    # Generate a simple explanation
    explanation = []

    if prediction == "spam":
        explanation.append(
            "The machine learning model identified this message "
            "as similar to spam messages in its training data."
        )
    else:
        explanation.append(
            "The machine learning model identified this message "
            "as similar to legitimate messages in its training data."
        )

    return {
        "prediction": prediction,
        "confidence": round(confidence, 4),
        "spam_confidence": round(spam_confidence, 4),
        "ham_confidence": round(ham_confidence, 4),
        "explanation": explanation,
        "model_type": "TF-IDF + Logistic Regression"
    }


if __name__ == "__main__":

    examples = [
        "Congratulations! You won a free prize. Click this link now!",
        "Hey, are we meeting for lunch today?",
        "Your bank account will be blocked. Verify your KYC immediately."
    ]

    for message in examples:
        print("\nMessage:", message)
        print("Result:", classify_message(message))
