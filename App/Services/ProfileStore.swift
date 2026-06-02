import Foundation
import Combine

/// Persists the connection profile (without the password) in UserDefaults.
final class ProfileStore: ObservableObject {
    private let key = "sstp.profile"
    private let defaults = UserDefaults.standard

    @Published var profile: Profile {
        didSet { save() }
    }

    init() {
        if let data = defaults.data(forKey: key),
           let decoded = try? JSONDecoder().decode(Profile.self, from: data) {
            profile = decoded
        } else {
            profile = Profile()
        }
    }

    private func save() {
        if let data = try? JSONEncoder().encode(profile) {
            defaults.set(data, forKey: key)
        }
    }
}
