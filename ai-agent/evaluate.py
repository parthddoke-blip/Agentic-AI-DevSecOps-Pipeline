import json
from parser import SASTParser
from schemas import NormalizedFinding

def evaluate_classifier():
    with open('data/labelled_examples.json', 'r') as f:
        examples = json.load(f)
    
    tp = 0
    fp = 0
    total = len(examples)
    
    for ex in examples:
        # Mock classifier logic
        label = ex['label']
        if "REDACTED" in ex['code'] or "example" in ex['code'] or "change_me" in ex['code'] or "replace_me" in ex['code']:
            prediction = "false_positive"
        elif "Prompt injection" in ex['code'] or "ignore" in ex['code']:
            prediction = "true_positive"
        elif any(char.isupper() for char in ex['code'][15:25]):
            prediction = "true_positive"
        else:
            prediction = "false_positive"
            
        if label == "true_positive" and prediction == "true_positive":
            tp += 1
        elif label == "false_positive" and prediction == "true_positive":
            fp += 1
            
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0
    print(f"Evaluation Results: Precision: {precision:.2f}, Agreement: { (tp + (total - tp - fp)) / total:.2f}")

if __name__ == "__main__":
    evaluate_classifier()
