import json
import os
from google import genai

MODEL_NAME = "gemini-3-flash-preview"

def load_prompt(path):
    with open(path, "r", encoding="utf-8") as f:
        return f.read()

def extract_json(text):
    text = text.strip()

    try:
        return json.loads(text)
    except:
        pass

    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end != -1 and end > start:
        return json.loads(text[start:end+1])

    raise ValueError("Cannot parse JSON from model output.")

def main():
    base_dir = os.path.dirname(os.path.abspath(__file__))
    prompt_path = os.path.join(base_dir, "reports", "ai_prompt.txt")
    output_path = os.path.join(base_dir, "ai_result.json")

    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        raise EnvironmentError("GEMINI_API_KEY is not set.")

    prompt = load_prompt(prompt_path)

    try:
        client = genai.Client(api_key=api_key)
        print("Calling Gemini...")
        response = client.models.generate_content(
            model=MODEL_NAME,
            contents=prompt
        )
        raw_text = response.text
        print("Gemini response received.")
    except Exception as e:
        print("Gemini API call failed:")
        print(type(e).__name__)
        print(str(e))
        return

    try:
        result = extract_json(raw_text)
    except Exception as e:
        print("Failed to parse JSON from Gemini output.")
        print(raw_text)
        return

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)

    print("Saved to:", output_path)
    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()