// A stand-in for SwiftUI's @State. In the macOS 27 SDK, @State is a macro whose
// plugin ships only with Xcode, so it doesn't build with the Command Line
// Tools alone. This wraps @StateObject (a plain property wrapper) instead.

import Combine
import SwiftUI

@propertyWrapper
struct ViewState<Value>: DynamicProperty {
    private final class Box: ObservableObject {
        @Published var value: Value
        init(_ value: Value) { self.value = value }
    }

    @StateObject private var box: Box

    init(wrappedValue: Value) {
        _box = StateObject(wrappedValue: Box(wrappedValue))
    }

    var wrappedValue: Value {
        get { box.value }
        nonmutating set { box.value = newValue }
    }

    var projectedValue: Binding<Value> {
        Binding(get: { box.value }, set: { box.value = $0 })
    }
}
