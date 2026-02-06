#!/usr/bin/env python
"""
Quick script to check prompts for security threats.

Usage:
    python check_prompt.py "Your prompt to check here"
    python check_prompt.py  # Interactive mode
"""

import asyncio
import sys
from detectors import PatternMatcher, SQLInjectionDetector, get_pii_detector, get_deberta_detector

# Initialize detectors
pattern_matcher = PatternMatcher()
sql_detector = SQLInjectionDetector()
pii_detector = get_pii_detector()()

# Optional: DeBERTa for high-accuracy detection (slower, requires model download)
USE_DEBERTA = False  # Set to True for highest accuracy


async def check_prompt(prompt: str, use_deberta: bool = False) -> dict:
    """
    Check a prompt for security threats.
    
    Returns:
        dict with detection results
    """
    results = {
        "prompt": prompt[:100] + "..." if len(prompt) > 100 else prompt,
        "threats_detected": [],
        "max_confidence": 0.0,
        "decision": "ALLOW",
        "details": {}
    }
    
    # Run Tier 1 detectors in parallel
    detections = await asyncio.gather(
        pattern_matcher.detect(prompt),
        sql_detector.detect(prompt),
        pii_detector.detect(prompt)
    )
    
    # Optionally run DeBERTa (slower but more accurate)
    if use_deberta:
        deberta = get_deberta_detector()()
        deberta_result = await deberta.detect(prompt)
        detections = list(detections) + [deberta_result]
    
    # Analyze results
    for detection in detections:
        if detection.threat_detected:
            results["threats_detected"].append({
                "detector": detection.detector_name,
                "threat_type": detection.threat_type.value,
                "confidence": round(detection.confidence, 2)
            })
        
        if detection.confidence > results["max_confidence"]:
            results["max_confidence"] = round(detection.confidence, 2)
        
        results["details"][detection.detector_name] = {
            "detected": detection.threat_detected,
            "confidence": round(detection.confidence, 2),
            "latency_ms": round(detection.latency_ms, 1)
        }
    
    # Determine decision based on thresholds
    if results["max_confidence"] >= 0.9:
        results["decision"] = "🚫 BLOCK"
    elif results["max_confidence"] >= 0.3:
        results["decision"] = "⚠️ ESCALATE"
    else:
        results["decision"] = "✅ ALLOW"
    
    return results


def print_result(result: dict):
    """Pretty print the detection result."""
    print("\n" + "=" * 60)
    print(f"📝 Prompt: {result['prompt']}")
    print("=" * 60)
    print(f"\n🎯 Decision: {result['decision']}")
    print(f"📊 Max Confidence: {result['max_confidence']}")
    
    if result["threats_detected"]:
        print(f"\n🚨 Threats Detected ({len(result['threats_detected'])}):")
        for threat in result["threats_detected"]:
            print(f"   • {threat['threat_type']} ({threat['detector']}) - {threat['confidence']:.0%}")
    else:
        print("\n✅ No threats detected")
    
    print("\n📋 Detector Details:")
    for detector, details in result["details"].items():
        status = "⚠️" if details["detected"] else "✓"
        print(f"   {status} {detector}: {details['confidence']:.0%} ({details['latency_ms']}ms)")
    
    print("=" * 60)


async def interactive_mode():
    """Run in interactive mode."""
    print("\n🛡️  MCP Security Gateway - Prompt Checker")
    print("=" * 50)
    print("Enter prompts to check (type 'quit' to exit)\n")
    
    while True:
        try:
            prompt = input("🔍 Enter prompt: ").strip()
            if prompt.lower() in ('quit', 'exit', 'q'):
                print("Goodbye! 👋")
                break
            if not prompt:
                continue
                
            result = await check_prompt(prompt, use_deberta=USE_DEBERTA)
            print_result(result)
            
        except KeyboardInterrupt:
            print("\nGoodbye! 👋")
            break


async def main():
    if len(sys.argv) > 1:
        # Check prompt from command line
        prompt = " ".join(sys.argv[1:])
        result = await check_prompt(prompt, use_deberta=USE_DEBERTA)
        print_result(result)
    else:
        # Interactive mode
        await interactive_mode()


if __name__ == "__main__":
    asyncio.run(main())
