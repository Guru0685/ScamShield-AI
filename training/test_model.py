
import joblib
from pathlib import Path

MODEL_PATH = Path("models/scam_model.pkl")

model = joblib.load(MODEL_PATH)

test_messages = [
    "Congratulations! You won a free prize. Click this link now!",
    "Hey, are we meeting for lunch today?",
    "Your bank account will be blocked. Verify your KYC immediately."
]

print("\nSCAMSHIELD AI - MODEL TEST\n")

for message in test_messages:
    prediction = model.predict([message])[0]

    print("Message:", message)
    print("Prediction:", prediction)
    print("-" * 60)
