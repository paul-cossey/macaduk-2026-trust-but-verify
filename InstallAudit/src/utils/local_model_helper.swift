// Copyright (c) 2026 Paul Cossey. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause
//
// On-device text generation with Apple Intelligence (FoundationModels), the same model TaskExplorer's
// built-in assistant uses. Compiled and run by local_model.py.
//
// Usage:
//   local_model_helper --check     report whether the on-device model is usable
//   local_model_helper < request   run one request: {"instructions": "...", "prompt": "..."} on stdin
//
// Always prints a single JSON object to stdout:
//   {"status": "ok", "text": "..."}
//   {"status": "unavailable", "reason": "..."}
//   {"status": "context_exceeded", "reason": "..."}
//   {"status": "refused", "reason": "..."}
//   {"status": "error", "reason": "..."}

import Foundation
import FoundationModels

func emit(_ status: String, _ key: String, _ value: String) {
    let payload = [ "status": status, key: value ]
    if let data = try? JSONSerialization.data(withJSONObject: payload), let text = String(data: data, encoding: .utf8) {
        print(text)
    }
}

// the content we pass is untrusted text to summarise, so use the guardrails meant for transforming supplied content
let model = SystemLanguageModel(useCase: .general, guardrails: .permissiveContentTransformations)

// mirrors TaskExplorer's AppleClient.unavailableReason
func unavailableReason() -> String? {
    switch model.availability {
    case .available: return nil
    case .unavailable(.appleIntelligenceNotEnabled):
        return "Apple Intelligence is turned off. Turn it on in System Settings › Apple Intelligence & Siri."
    case .unavailable(.deviceNotEligible): return "This Mac doesn't support Apple Intelligence."
    case .unavailable(.modelNotReady): return "The Apple Intelligence model isn't ready yet (still downloading?)."
    case .unavailable: return "Apple Intelligence isn't available right now."
    }
}

// context overflow? (macOS 26 throws a GenerationError, macOS 27 a LanguageModelError); mirrors TaskExplorer
func isContextOverflow(_ error: Error) -> Bool {
    if let error = error as? LanguageModelSession.GenerationError, case .exceededContextWindowSize = error { return true }
    #if compiler(>=6.4)
    if #available(macOS 27.0, *), let error = error as? LanguageModelError, case .contextSizeExceeded = error { return true }
    #endif
    let nsError = error as NSError
    if nsError.domain == "com.apple.GenerativeFunctionsFoundation.GenerativeError", nsError.code == 4050000 { return true }
    let message = error.localizedDescription
    return message.contains("maximum allowed") || message.contains("exceeds the maximum") || message.contains("context size")
}

// declined by the model or its guardrails?
func isRefusal(_ error: Error) -> Bool {
    if let error = error as? LanguageModelSession.GenerationError {
        switch error {
        case .guardrailViolation, .refusal: return true
        default: break
        }
    }
    #if compiler(>=6.4)
    if #available(macOS 27.0, *), let error = error as? LanguageModelError {
        switch error {
        case .guardrailViolation, .refusal: return true
        default: break
        }
    }
    #endif
    return false
}

if let reason = unavailableReason() {
    emit("unavailable", "reason", reason)
    exit(0)
}

if CommandLine.arguments.contains("--check") {
    emit("ok", "text", "")
    exit(0)
}

let input = FileHandle.standardInput.readDataToEndOfFile()
guard let request = try? JSONSerialization.jsonObject(with: input) as? [String: String],
      let instructions = request["instructions"], let prompt = request["prompt"], !prompt.isEmpty else {
    emit("error", "reason", "Expected {\"instructions\": ..., \"prompt\": ...} on stdin.")
    exit(0)
}

let done = DispatchSemaphore(value: 0)
Task {
    defer { done.signal() }
    do {
        let session = LanguageModelSession(model: model, instructions: instructions)
        // greedy sampling: the small model's answers vary a lot run to run otherwise (as in TaskExplorer)
        let response = try await session.respond(to: prompt, options: GenerationOptions(samplingMode: .greedy))
        emit("ok", "text", response.content.trimmingCharacters(in: .whitespacesAndNewlines))
    } catch let error where isContextOverflow(error) {
        emit("context_exceeded", "reason", "The input was too large for the on-device model's context window.")
    } catch let error where isRefusal(error) {
        emit("refused", "reason", "The on-device model declined this request (\(error.localizedDescription)).")
    } catch {
        emit("error", "reason", error.localizedDescription)
    }
}
done.wait()
