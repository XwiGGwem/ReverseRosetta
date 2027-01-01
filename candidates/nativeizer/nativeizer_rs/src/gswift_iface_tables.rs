// Generated from sbt/gswift_iface.py CONFORMERS / RUNTIME — do not edit by hand.
pub const CONFORMERS: &[(&str, &[&str])] = &[
    ("Sequence", &[
        "public struct GswSelfIter: Sequence, IteratorProtocol { public mutating func next() -> Int? { nil } }",
        "public struct GswColl: Collection { public var startIndex: Int { 0 }; public var endIndex: Int { 1 }\n  public subscript(i: Int) -> Int { i }; public func index(after i: Int) -> Int { i + 1 } }",
    ]),
    ("AsyncIteratorProtocol", &[
        "public struct GswAsyncIter: Swift.AsyncIteratorProtocol { public mutating func next() async -> Int? { nil } }",
    ]),
    ("Collection", &[
        "public struct GswColl: Collection { public var startIndex: Int { 0 }; public var endIndex: Int { 1 }\n  public subscript(i: Int) -> Int { i }; public func index(after i: Int) -> Int { i + 1 } }",
    ]),
    ("Comparable", &[
        "public struct GswCmp: Comparable { var x = 0; public static func < (a: GswCmp, b: GswCmp) -> Bool { a.x < b.x } }",
    ]),
    ("Hashable", &[
        "public struct GswHash: Hashable { var x = 0 }",
    ]),
    ("LocalizedError", &[
        "public struct GswLErr: LocalizedError {}",
    ]),
    ("Error", &[
        "public struct GswNSErr: CustomNSError {}",
        "public struct GswNSErrCode: CustomNSError, RawRepresentable { public var rawValue: Int\n  public init(rawValue: Int) { self.rawValue = rawValue } }",
        "public struct GswErrRaw: Swift.Error, Swift.RawRepresentable { public var rawValue: Swift.Int; public init(rawValue: Swift.Int) { self.rawValue = rawValue } }",
    ]),
    ("RawRepresentable", &[
        "public struct GswRawEInt: Swift.RawRepresentable, Swift.Encodable { public var rawValue: Swift.Int; public init(rawValue: Swift.Int) { self.rawValue = rawValue } }",
        "public struct GswRawEInt8: Swift.RawRepresentable, Swift.Encodable { public var rawValue: Swift.Int8; public init(rawValue: Swift.Int8) { self.rawValue = rawValue } }",
        "public struct GswRawEInt32: Swift.RawRepresentable, Swift.Encodable { public var rawValue: Swift.Int32; public init(rawValue: Swift.Int32) { self.rawValue = rawValue } }",
        "public struct GswRawEInt64: Swift.RawRepresentable, Swift.Encodable { public var rawValue: Swift.Int64; public init(rawValue: Swift.Int64) { self.rawValue = rawValue } }",
        "public struct GswRawEUInt16: Swift.RawRepresentable, Swift.Encodable { public var rawValue: Swift.UInt16; public init(rawValue: Swift.UInt16) { self.rawValue = rawValue } }",
        "public struct GswRawEUInt32: Swift.RawRepresentable, Swift.Encodable { public var rawValue: Swift.UInt32; public init(rawValue: Swift.UInt32) { self.rawValue = rawValue } }",
        "public struct GswRawEUInt64: Swift.RawRepresentable, Swift.Encodable { public var rawValue: Swift.UInt64; public init(rawValue: Swift.UInt64) { self.rawValue = rawValue } }",
        "public struct GswRawDInt: Swift.RawRepresentable, Swift.Decodable { public var rawValue: Swift.Int; public init?(rawValue: Swift.Int) { self.rawValue = rawValue } }",
        "public struct GswRawDInt8: Swift.RawRepresentable, Swift.Decodable { public var rawValue: Swift.Int8; public init?(rawValue: Swift.Int8) { self.rawValue = rawValue } }",
        "public struct GswRawDInt32: Swift.RawRepresentable, Swift.Decodable { public var rawValue: Swift.Int32; public init?(rawValue: Swift.Int32) { self.rawValue = rawValue } }",
        "public struct GswRawDInt64: Swift.RawRepresentable, Swift.Decodable { public var rawValue: Swift.Int64; public init?(rawValue: Swift.Int64) { self.rawValue = rawValue } }",
        "public struct GswRawDUInt16: Swift.RawRepresentable, Swift.Decodable { public var rawValue: Swift.UInt16; public init?(rawValue: Swift.UInt16) { self.rawValue = rawValue } }",
        "public struct GswRawDUInt32: Swift.RawRepresentable, Swift.Decodable { public var rawValue: Swift.UInt32; public init?(rawValue: Swift.UInt32) { self.rawValue = rawValue } }",
        "public struct GswRawDUInt64: Swift.RawRepresentable, Swift.Decodable { public var rawValue: Swift.UInt64; public init?(rawValue: Swift.UInt64) { self.rawValue = rawValue } }",
        "public struct GswRawH: Swift.RawRepresentable, Swift.Hashable { public var rawValue: Swift.Int; public init(rawValue: Swift.Int) { self.rawValue = rawValue } }",
        "public struct GswRawCK: Swift.RawRepresentable, Swift.CodingKeyRepresentable { public var rawValue: Swift.String; public init(rawValue: Swift.String) { self.rawValue = rawValue } }",
    ]),
    ("SerialExecutor", &[
        "public final class GswExecutor: SerialExecutor { public func enqueue(_ job: consuming ExecutorJob) {} }",
    ]),
    ("LazySequenceProtocol", &[
        "public struct GswLazy: LazySequenceProtocol { public typealias Element = Int; public typealias Elements = GswLazy\n  public struct Iterator: IteratorProtocol { public mutating func next() -> Int? { nil } }\n  public func makeIterator() -> Iterator { Iterator() } }",
    ]),
    ("ExpressibleByStringInterpolation", &[
        "public struct GswStrInterp: ExpressibleByStringInterpolation { public init(stringLiteral value: String) {} }",
    ]),
    ("_AccessibilityNotifications", &[
        "public struct GswAXNotif: Accessibility._AccessibilityNotifications { public typealias _Info = Swift.Int }",
    ]),
    ("_SwiftNewtypeWrapper", &[
        "public struct GswNewtype: _SwiftNewtypeWrapper, Hashable { public var rawValue: Int\n  public init(rawValue: Int) { self.rawValue = rawValue } }",
    ]),
    ("TextOutputStream", &[
        "public struct GswOut: TextOutputStream { public mutating func write(_ s: String) {} }",
    ]),
    ("View", &[
        "public struct GswView: SwiftUI.View { public var body: SwiftUI.EmptyView { SwiftUI.EmptyView() } }",
        "public struct GswViewAnim: SwiftUI.View, SwiftUI.Animatable { public var animatableData: Double = 0\n  public var body: SwiftUI.EmptyView { SwiftUI.EmptyView() } }",
    ]),
    ("ViewModifier", &[
        "public struct GswViewModifier: SwiftUI.ViewModifier { public typealias Body = SwiftUI.EmptyView\n  public func body(content: Self.Content) -> SwiftUI.EmptyView { SwiftUI.EmptyView() } }",
        "public struct GswViewModifierAnim: SwiftUI.ViewModifier, SwiftUI.Animatable { public typealias Body = SwiftUI.EmptyView\n  public var animatableData: Double = 0\n  public func body(content: Self.Content) -> SwiftUI.EmptyView { SwiftUI.EmptyView() } }",
        "public struct GswViewModifierNever: SwiftUI.ViewModifier { public typealias Body = Swift.Never }",
    ]),
    ("EnvironmentKey", &[
        "public struct GswEnvKey: SwiftUI.EnvironmentKey { public typealias Value = Int\n  public static var defaultValue: Int { 0 } }",
        "public struct GswEnvKeyNE: SwiftUI.EnvironmentKey { public typealias Value = GswEnvValNE\n  public static var defaultValue: GswEnvValNE { GswEnvValNE() } }\npublic struct GswEnvValNE {}",
    ]),
    ("Commands", &[
        "public struct GswCommands: SwiftUI.Commands { public typealias Body = SwiftUI.EmptyCommands\n  public var body: SwiftUI.EmptyCommands { SwiftUI.EmptyCommands() }; public init() {} }",
    ]),
    ("Animatable", &[
        "public struct GswAnim: SwiftUI.Animatable { public var animatableData: Double = 0 }",
        "public struct GswAnimEmpty: SwiftUI.Animatable { public typealias AnimatableData = SwiftUI.EmptyAnimatableData }",
    ]),
    ("Shape", &[
        "public struct GswShape: SwiftUI.Shape { public func path(in rect: CGRect) -> SwiftUI.Path { SwiftUI.Path() } }",
    ]),
    ("ShapeStyle", &[
        "public struct GswShapeStyle: SwiftUI.ShapeStyle {}",
        "public struct GswShapeStyleRes: SwiftUI.ShapeStyle { public typealias Resolved = SwiftUI.Color\n  public func resolve(in environment: SwiftUI.EnvironmentValues) -> SwiftUI.Color { .red } }",
    ]),
    ("Layout", &[
        "public struct GswLayout: SwiftUI.Layout {\n  public func sizeThatFits(proposal: SwiftUI.ProposedViewSize, subviews: Self.Subviews, cache: inout ()) -> CGSize { .zero }\n  public func placeSubviews(in bounds: CGRect, proposal: SwiftUI.ProposedViewSize, subviews: Self.Subviews, cache: inout ()) {} }",
    ]),
    ("Transition", &[
        "public struct GswTransition: SwiftUI.Transition {\n  public func body(content: Self.Content, phase: SwiftUI.TransitionPhase) -> SwiftUI.EmptyView { SwiftUI.EmptyView() } }",
    ]),
    ("DynamicProperty", &[
        "public struct GswDynProp: SwiftUI.DynamicProperty {}",
    ]),
    ("NSViewRepresentable", &[
        "public struct GswNSViewRep: SwiftUI.NSViewRepresentable { public typealias NSViewType = NSView\n  public func makeNSView(context: Self.Context) -> NSView { NSView() }\n  public func updateNSView(_ nsView: NSView, context: Self.Context) {} }",
    ]),
    ("NSViewControllerRepresentable", &[
        "public struct GswNSVCRep: SwiftUI.NSViewControllerRepresentable { public typealias NSViewControllerType = NSViewController\n  public func makeNSViewController(context: Self.Context) -> NSViewController { NSViewController() }\n  public func updateNSViewController(_ v: NSViewController, context: Self.Context) {} }",
    ]),
    ("ToolbarContent", &[
        "public struct GswToolbar: SwiftUI.ToolbarContent {\n  public var body: some SwiftUI.ToolbarContent { SwiftUI.ToolbarItemGroup { SwiftUI.EmptyView() } } }",
    ]),
    ("Scene", &[
        "public struct GswScene: SwiftUI.Scene {\n  public var body: some SwiftUI.Scene { SwiftUI.WindowGroup { SwiftUI.EmptyView() } } }",
    ]),
    ("PreferenceKey", &[
        "public struct GswPrefKey: SwiftUI.PreferenceKey { public static var defaultValue: Int { 0 }\n  public static func reduce(value: inout Int, nextValue: () -> Int) { value = nextValue() } }",
    ]),
    ("GeometryEffect", &[
        "public struct GswGeoEffect: SwiftUI.GeometryEffect { public var animatableData: SwiftUI.EmptyAnimatableData = .init()\n  public func effectValue(size: CGSize) -> SwiftUI.ProjectionTransform { SwiftUI.ProjectionTransform() } }",
    ]),
    ("ScrollTargetBehavior", &[
        "public struct GswScrollTarget: SwiftUI.ScrollTargetBehavior {\n  public func updateTarget(_ target: inout SwiftUI.ScrollTarget, context: Self.TargetContext) {} }",
    ]),
    ("AlignmentID", &[
        "public struct GswAlignment: SwiftUI.AlignmentID { public static func defaultValue(in context: SwiftUI.ViewDimensions) -> CGFloat { 0 } }",
    ]),
    ("DropDelegate", &[
        "public struct GswDropDelegate: SwiftUI.DropDelegate { public func performDrop(info: SwiftUI.DropInfo) -> Bool { false } }",
    ]),
    ("PreviewProvider", &[
        "public struct GswPreview: SwiftUI.PreviewProvider { public static var previews: SwiftUI.EmptyView { SwiftUI.EmptyView() } }",
    ]),
    ("PersistentModel", &[
        "public final class GswModel: SwiftData.PersistentModel {\n  public init(backingData: any SwiftData.BackingData<GswModel>) {}\n  public var persistentBackingData: any SwiftData.BackingData<GswModel> { get { fatalError() } set {} }\n  public static var schemaMetadata: [SwiftData.Schema.PropertyMetadata] { [] } }",
    ]),
    ("CustomNSError", &[
        "public struct GswCustomNSErr: CustomNSError {}",
    ]),
    ("AttributedStringKey", &[
        "public struct GswAttrKey: AttributedStringKey { public typealias Value = Int\n  public static var name: String { \"GswAttrKey\" } }",
    ]),
    ("AttributeScope", &[
        "public struct GswAttrScope: AttributeScope {}",
    ]),
    ("DataProtocol", &[
        "public struct GswData: DataProtocol, ContiguousBytes {\n  public typealias Element = UInt8\n  public typealias Index = Int\n  public typealias Regions = [GswData]\n  public var startIndex: Int { 0 }\n  public var endIndex: Int { 0 }\n  public subscript(i: Int) -> UInt8 { 0 }\n  public var regions: [GswData] { [self] }\n  public func index(after i: Int) -> Int { i + 1 }\n  public func index(before i: Int) -> Int { i - 1 }\n  public func index(_ i: Int, offsetBy d: Int) -> Int { i + d }\n  public func distance(from i: Int, to j: Int) -> Int { j - i }\n  public func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R { try body(UnsafeRawBufferPointer(start: nil, count: 0)) } }",
    ]),
    ("MutableDataProtocol", &[
        "public struct GswMData: MutableDataProtocol, ContiguousBytes {\n  public var storage: [UInt8] = []\n  public init() {}\n  public typealias Element = UInt8\n  public typealias Index = Int\n  public typealias Regions = [GswMData]\n  public var startIndex: Int { storage.startIndex }\n  public var endIndex: Int { storage.endIndex }\n  public subscript(i: Int) -> UInt8 { get { storage[i] } set { storage[i] = newValue } }\n  public mutating func replaceSubrange<C: Collection>(_ subrange: Range<Int>, with newElements: C) where C.Element == UInt8 { storage.replaceSubrange(subrange, with: newElements) }\n  public var regions: [GswMData] { [self] }\n  public func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R { try body(UnsafeRawBufferPointer(start: nil, count: 0)) } }",
    ]),
    ("_BridgedNSError", &[
        "public struct GswBridgedErr: _BridgedNSError { public var rawValue: Int\n  public init(rawValue: Int) { self.rawValue = rawValue }\n  public static var _nsErrorDomain: String { \"Gsw\" }\n  public static func == (a: GswBridgedErr, b: GswBridgedErr) -> Bool { a.rawValue == b.rawValue } }",
    ]),
    ("_BridgedStoredNSError", &[
        "public struct GswStoredNSErr: _BridgedStoredNSError {\n  public typealias Code = GswStoredCode\n  public var _nsError: NSError\n  public init(_nsError error: NSError) { self._nsError = error } }\npublic enum GswStoredCode: Int, _ErrorCodeProtocol { public typealias _ErrorType = GswStoredNSErr\n  case none }",
    ]),
    ("EncodableAttributedStringKey", &[
        "public struct GswEncKey: EncodableAttributedStringKey { public typealias Value = Int\n  public static var name: String { \"GswEncKey\" } }",
    ]),
    ("DecodableAttributedStringKey", &[
        "public struct GswDecKey: DecodableAttributedStringKey { public typealias Value = Int\n  public static var name: String { \"GswDecKey\" } }",
    ]),
    ("MarkdownDecodableAttributedStringKey", &[
        "public struct GswMKey: MarkdownDecodableAttributedStringKey { public typealias Value = Int\n  public static var name: String { \"GswMKey\" }\n  public static func decodeMarkdown(from decoder: Decoder) throws -> Int { 0 } }",
    ]),
    ("ObservableObject", &[
        "public final class GswObsObj: ObservableObject { public typealias ObjectWillChangePublisher = ObservableObjectPublisher\n  public init() {} }",
    ]),
    ("_CFObject", &[
        "public class GswCfo: CoreFoundation._CFObject { public required init(_cfObject: Swift.UnsafeRawPointer) {} }",
    ]),
    ("RangeReplaceableCollection", &[
        "public struct GswRRC: RangeReplaceableCollection, BidirectionalCollection, MutableCollection {\n  public typealias Element = Int\n  public typealias SubSequence = GswRRC\n  public var storage: [Int] = []\n  public init() {}\n  public var startIndex: Int { storage.startIndex }\n  public var endIndex: Int { storage.endIndex }\n  public subscript(i: Int) -> Int { get { storage[i] } set { storage[i] = newValue } }\n  public subscript(bounds: Range<Int>) -> GswRRC { get { GswRRC() } set {} }\n  public func index(after i: Int) -> Int { i + 1 }\n  public func index(before i: Int) -> Int { i - 1 }\n  public mutating func replaceSubrange<C: Collection>(_ subrange: Range<Int>, with newElements: C) where C.Element == Int {} }",
    ]),
    ("RandomAccessCollection", &[
        "public struct GswRAC: RandomAccessCollection {\n  public typealias Element = Int\n  public typealias Indices = Range<Int>\n  public var storage: [Int] = []\n  public init() {}\n  public var startIndex: Int { 0 }\n  public var endIndex: Int { storage.count }\n  public subscript(i: Int) -> Int { storage[i] } }",
    ]),
    ("MutableCollection", &[
        "public struct GswMC: MutableCollection, BidirectionalCollection {\n  public typealias Element = Int\n  public var storage: [Int] = []\n  public init() {}\n  public var startIndex: Int { 0 }\n  public var endIndex: Int { storage.count }\n  public subscript(i: Int) -> Int { get { storage[i] } set { storage[i] = newValue } }\n  public func index(after i: Int) -> Int { i + 1 }\n  public func index(before i: Int) -> Int { i - 1 } }",
    ]),
    ("BidirectionalCollection", &[
        "public struct GswBC: BidirectionalCollection {\n  public typealias Element = Int\n  public var storage: [Int] = []\n  public init() {}\n  public var startIndex: Int { 0 }\n  public var endIndex: Int { storage.count }\n  public subscript(i: Int) -> Int { storage[i] }\n  public func index(after i: Int) -> Int { i + 1 }\n  public func index(before i: Int) -> Int { i - 1 } }",
    ]),
    ("Strideable", &[
        "public struct GswStride: Strideable {\n  public var x: Int = 0\n  public init(x: Int = 0) { self.x = x }\n  public func distance(to other: GswStride) -> Int { other.x - x }\n  public func advanced(by n: Int) -> GswStride { GswStride(x: x + n) } }",
    ]),
    ("SetAlgebra", &[
        "public struct GswSet: SetAlgebra {\n  public typealias Element = Int\n  public init() {}\n  public func contains(_ m: Int) -> Bool { false }\n  @discardableResult public mutating func insert(_ m: Int) -> (inserted: Bool, memberAfterInsert: Int) { (true, m) }\n  @discardableResult public mutating func update(with m: Int) -> Int? { nil }\n  @discardableResult public mutating func remove(_ m: Int) -> Int? { nil }\n  public func union(_ o: GswSet) -> GswSet { self }\n  public func intersection(_ o: GswSet) -> GswSet { self }\n  public func symmetricDifference(_ o: GswSet) -> GswSet { self }\n  public mutating func formUnion(_ o: GswSet) {}\n  public mutating func formIntersection(_ o: GswSet) {}\n  public mutating func formSymmetricDifference(_ o: GswSet) {}\n  public func subtracting(_ o: GswSet) -> GswSet { self }\n  public func isSubset(of o: GswSet) -> Bool { true }\n  public func isSuperset(of o: GswSet) -> Bool { true }\n  public func isDisjoint(with o: GswSet) -> Bool { true } }",
    ]),
    ("KeyedEncodingContainerProtocol", &[
        "public struct GswKEC: Swift.KeyedEncodingContainerProtocol {\n  public struct GswKey: Swift.CodingKey {\n    public var stringValue: String = \"\"\n    public var intValue: Int? = nil\n    public init?(stringValue: String) { self.stringValue = stringValue }\n    public init?(intValue: Int) { self.intValue = intValue } }\n  public typealias Key = GswKey\n  public var codingPath: [Swift.CodingKey] = []\n  public mutating func encodeNil(forKey key: Self.Key) throws {}\n  public mutating func encode(_ value: Swift.Bool, forKey key: Self.Key) throws {}\n  public mutating func encode(_ value: Swift.String, forKey key: Self.Key) throws {}\n  public mutating func encode(_ value: Swift.Double, forKey key: Self.Key) throws {}\n  public mutating func encode(_ value: Swift.Float, forKey key: Self.Key) throws {}\n  public mutating func encode(_ value: Swift.Int, forKey key: Self.Key) throws {}\n  public mutating func encode(_ value: Swift.Int8, forKey key: Self.Key) throws {}\n  public mutating func encode(_ value: Swift.Int16, forKey key: Self.Key) throws {}\n  public mutating func encode(_ value: Swift.Int32, forKey key: Self.Key) throws {}\n  public mutating func encode(_ value: Swift.Int64, forKey key: Self.Key) throws {}\n  public mutating func encode(_ value: Swift.UInt, forKey key: Self.Key) throws {}\n  public mutating func encode(_ value: Swift.UInt8, forKey key: Self.Key) throws {}\n  public mutating func encode(_ value: Swift.UInt16, forKey key: Self.Key) throws {}\n  public mutating func encode(_ value: Swift.UInt32, forKey key: Self.Key) throws {}\n  public mutating func encode(_ value: Swift.UInt64, forKey key: Self.Key) throws {}\n  public mutating func encode<T>(_ value: T, forKey key: Self.Key) throws where T: Swift.Encodable {}\n  public mutating func nestedContainer<NestedKey>(keyedBy keyType: NestedKey.Type, forKey key: Self.Key) -> Swift.KeyedEncodingContainer<NestedKey> where NestedKey: Swift.CodingKey { fatalError() }\n  public mutating func nestedUnkeyedContainer(forKey key: Self.Key) -> any Swift.UnkeyedEncodingContainer { fatalError() }\n  public mutating func superEncoder() -> any Swift.Encoder { fatalError() }\n  public mutating func superEncoder(forKey key: Self.Key) -> any Swift.Encoder { fatalError() } }",
    ]),
    ("KeyedDecodingContainerProtocol", &[
        "public struct GswKDC: Swift.KeyedDecodingContainerProtocol {\n  public struct GswKey: Swift.CodingKey {\n    public var stringValue: String = \"\"\n    public var intValue: Int? = nil\n    public init?(stringValue: String) { self.stringValue = stringValue }\n    public init?(intValue: Int) { self.intValue = intValue } }\n  public typealias Key = GswKey\n  public var codingPath: [Swift.CodingKey] = []\n  public var allKeys: [GswKey] = []\n  public func contains(_ key: Self.Key) -> Bool { false }\n  public func decodeNil(forKey key: Self.Key) throws -> Bool { true }\n  public func decode(_ type: Swift.Bool.Type, forKey key: Self.Key) throws -> Swift.Bool { false }\n  public func decode(_ type: Swift.String.Type, forKey key: Self.Key) throws -> Swift.String { \"\" }\n  public func decode(_ type: Swift.Double.Type, forKey key: Self.Key) throws -> Swift.Double { 0 }\n  public func decode(_ type: Swift.Float.Type, forKey key: Self.Key) throws -> Swift.Float { 0 }\n  public func decode(_ type: Swift.Int.Type, forKey key: Self.Key) throws -> Swift.Int { 0 }\n  public func decode(_ type: Swift.Int8.Type, forKey key: Self.Key) throws -> Swift.Int8 { 0 }\n  public func decode(_ type: Swift.Int16.Type, forKey key: Self.Key) throws -> Swift.Int16 { 0 }\n  public func decode(_ type: Swift.Int32.Type, forKey key: Self.Key) throws -> Swift.Int32 { 0 }\n  public func decode(_ type: Swift.Int64.Type, forKey key: Self.Key) throws -> Swift.Int64 { 0 }\n  public func decode(_ type: Swift.UInt.Type, forKey key: Self.Key) throws -> Swift.UInt { 0 }\n  public func decode(_ type: Swift.UInt8.Type, forKey key: Self.Key) throws -> Swift.UInt8 { 0 }\n  public func decode(_ type: Swift.UInt16.Type, forKey key: Self.Key) throws -> Swift.UInt16 { 0 }\n  public func decode(_ type: Swift.UInt32.Type, forKey key: Self.Key) throws -> Swift.UInt32 { 0 }\n  public func decode(_ type: Swift.UInt64.Type, forKey key: Self.Key) throws -> Swift.UInt64 { 0 }\n  public func decode<T>(_ type: T.Type, forKey key: Self.Key) throws -> T where T: Swift.Decodable { fatalError() }\n  public func nestedContainer<NestedKey>(keyedBy type: NestedKey.Type, forKey key: Self.Key) throws -> Swift.KeyedDecodingContainer<NestedKey> where NestedKey: Swift.CodingKey { fatalError() }\n  public func nestedUnkeyedContainer(forKey key: Self.Key) throws -> any Swift.UnkeyedDecodingContainer { fatalError() }\n  public func superDecoder() throws -> any Swift.Decoder { fatalError() }\n  public func superDecoder(forKey key: Self.Key) throws -> any Swift.Decoder { fatalError() } }",
    ]),
    ("UnkeyedEncodingContainer", &[
        "public struct GswUEC: Swift.UnkeyedEncodingContainer {\n  public var codingPath: [Swift.CodingKey] = []\n  public var count: Int = 0\n  public mutating func encodeNil() throws {}\n  public mutating func encode(_ value: Swift.Bool) throws {}\n  public mutating func encode(_ value: Swift.String) throws {}\n  public mutating func encode(_ value: Swift.Double) throws {}\n  public mutating func encode(_ value: Swift.Float) throws {}\n  public mutating func encode(_ value: Swift.Int) throws {}\n  public mutating func encode(_ value: Swift.Int8) throws {}\n  public mutating func encode(_ value: Swift.Int16) throws {}\n  public mutating func encode(_ value: Swift.Int32) throws {}\n  public mutating func encode(_ value: Swift.Int64) throws {}\n  public mutating func encode(_ value: Swift.UInt) throws {}\n  public mutating func encode(_ value: Swift.UInt8) throws {}\n  public mutating func encode(_ value: Swift.UInt16) throws {}\n  public mutating func encode(_ value: Swift.UInt32) throws {}\n  public mutating func encode(_ value: Swift.UInt64) throws {}\n  public mutating func encode<T>(_ value: T) throws where T: Swift.Encodable {}\n  public mutating func nestedContainer<NestedKey>(keyedBy keyType: NestedKey.Type) -> Swift.KeyedEncodingContainer<NestedKey> where NestedKey: Swift.CodingKey { fatalError() }\n  public mutating func nestedUnkeyedContainer() -> any Swift.UnkeyedEncodingContainer { fatalError() }\n  public mutating func superEncoder() -> any Swift.Encoder { fatalError() } }",
    ]),
    ("UnkeyedDecodingContainer", &[
        "public struct GswUDC: Swift.UnkeyedDecodingContainer {\n  public var codingPath: [Swift.CodingKey] = []\n  public var count: Int? = 0\n  public var isAtEnd: Bool = true\n  public var currentIndex: Int = 0\n  public mutating func decodeNil() throws -> Bool { true }\n  public mutating func decode(_ type: Swift.Bool.Type) throws -> Swift.Bool { false }\n  public mutating func decode(_ type: Swift.String.Type) throws -> Swift.String { \"\" }\n  public mutating func decode(_ type: Swift.Double.Type) throws -> Swift.Double { 0 }\n  public mutating func decode(_ type: Swift.Float.Type) throws -> Swift.Float { 0 }\n  public mutating func decode(_ type: Swift.Int.Type) throws -> Swift.Int { 0 }\n  public mutating func decode(_ type: Swift.Int8.Type) throws -> Swift.Int8 { 0 }\n  public mutating func decode(_ type: Swift.Int16.Type) throws -> Swift.Int16 { 0 }\n  public mutating func decode(_ type: Swift.Int32.Type) throws -> Swift.Int32 { 0 }\n  public mutating func decode(_ type: Swift.Int64.Type) throws -> Swift.Int64 { 0 }\n  public mutating func decode(_ type: Swift.UInt.Type) throws -> Swift.UInt { 0 }\n  public mutating func decode(_ type: Swift.UInt8.Type) throws -> Swift.UInt8 { 0 }\n  public mutating func decode(_ type: Swift.UInt16.Type) throws -> Swift.UInt16 { 0 }\n  public mutating func decode(_ type: Swift.UInt32.Type) throws -> Swift.UInt32 { 0 }\n  public mutating func decode(_ type: Swift.UInt64.Type) throws -> Swift.UInt64 { 0 }\n  public mutating func decode<T>(_ type: T.Type) throws -> T where T: Swift.Decodable { fatalError() }\n  public mutating func nestedContainer<NestedKey>(keyedBy type: NestedKey.Type) throws -> Swift.KeyedDecodingContainer<NestedKey> where NestedKey: Swift.CodingKey { fatalError() }\n  public mutating func nestedUnkeyedContainer() throws -> any Swift.UnkeyedDecodingContainer { fatalError() }\n  public mutating func superDecoder() throws -> any Swift.Decoder { fatalError() } }",
    ]),
    ("SingleValueEncodingContainer", &[
        "public struct GswSVEC: Swift.SingleValueEncodingContainer {\n  public var codingPath: [Swift.CodingKey] = []\n  public mutating func encodeNil() throws {}\n  public mutating func encode(_ value: Swift.Bool) throws {}\n  public mutating func encode(_ value: Swift.String) throws {}\n  public mutating func encode(_ value: Swift.Double) throws {}\n  public mutating func encode(_ value: Swift.Float) throws {}\n  public mutating func encode(_ value: Swift.Int) throws {}\n  public mutating func encode(_ value: Swift.Int8) throws {}\n  public mutating func encode(_ value: Swift.Int16) throws {}\n  public mutating func encode(_ value: Swift.Int32) throws {}\n  public mutating func encode(_ value: Swift.Int64) throws {}\n  public mutating func encode(_ value: Swift.UInt) throws {}\n  public mutating func encode(_ value: Swift.UInt8) throws {}\n  public mutating func encode(_ value: Swift.UInt16) throws {}\n  public mutating func encode(_ value: Swift.UInt32) throws {}\n  public mutating func encode(_ value: Swift.UInt64) throws {}\n  public mutating func encode<T>(_ value: T) throws where T: Swift.Encodable {} }",
    ]),
    ("SingleValueDecodingContainer", &[
        "public struct GswSVDC: Swift.SingleValueDecodingContainer {\n  public var codingPath: [Swift.CodingKey] = []\n  public func decodeNil() -> Bool { true }\n  public func decode(_ type: Swift.Bool.Type) throws -> Swift.Bool { false }\n  public func decode(_ type: Swift.String.Type) throws -> Swift.String { \"\" }\n  public func decode(_ type: Swift.Double.Type) throws -> Swift.Double { 0 }\n  public func decode(_ type: Swift.Float.Type) throws -> Swift.Float { 0 }\n  public func decode(_ type: Swift.Int.Type) throws -> Swift.Int { 0 }\n  public func decode(_ type: Swift.Int8.Type) throws -> Swift.Int8 { 0 }\n  public func decode(_ type: Swift.Int16.Type) throws -> Swift.Int16 { 0 }\n  public func decode(_ type: Swift.Int32.Type) throws -> Swift.Int32 { 0 }\n  public func decode(_ type: Swift.Int64.Type) throws -> Swift.Int64 { 0 }\n  public func decode(_ type: Swift.UInt.Type) throws -> Swift.UInt { 0 }\n  public func decode(_ type: Swift.UInt8.Type) throws -> Swift.UInt8 { 0 }\n  public func decode(_ type: Swift.UInt16.Type) throws -> Swift.UInt16 { 0 }\n  public func decode(_ type: Swift.UInt32.Type) throws -> Swift.UInt32 { 0 }\n  public func decode(_ type: Swift.UInt64.Type) throws -> Swift.UInt64 { 0 }\n  public func decode<T>(_ type: T.Type) throws -> T where T: Swift.Decodable { fatalError() } }",
    ]),
    ("AppIntent", &[
        "public struct GswAI: AppIntents.AppIntent {\n  public typealias PerformResult = Swift.Never\n  public static var title: Foundation.LocalizedStringResource { fatalError() }\n  public func perform() async throws -> Swift.Never { fatalError() }\n  public init() {}\n}\npublic struct GswSummary: AppIntents.ParameterSummary { public typealias Intent = GswAI }",
    ]),
    ("AppShortcutsProvider", &[
        "public struct GswASP: AppIntents.AppShortcutsProvider { public static var appShortcuts: [AppIntents.AppShortcut] { } }",
    ]),
    ("OpenIntent", &[
        "public struct GswOI: AppIntents.OpenIntent {\n  public typealias Value = GswVal\n  public var target: GswVal = GswVal()\n  public typealias PerformResult = Swift.Never\n  public static var title: Foundation.LocalizedStringResource { fatalError() }\n  public func perform() async throws -> Swift.Never { fatalError() }\n  public init() {}\n}\npublic struct GswVal: AppIntents.AppValue {\n  public typealias ValueType = GswVal\n  public typealias UnwrappedType = GswVal\n  public typealias Specification = AppIntents.EmptyResolverSpecification<Swift.String>\n  public static var defaultResolverSpecification: AppIntents.EmptyResolverSpecification<Swift.String> { fatalError() }\n  public static var typeDisplayRepresentation: AppIntents.TypeDisplayRepresentation { fatalError() } }",
    ]),
    ("DynamicOptionsProvider", &[
        "public struct GswDOP: AppIntents.DynamicOptionsProvider {\n  public typealias Result = [GswVal]\n  public func results() async throws -> [GswVal] { [] }\n}\npublic struct GswVal: AppIntents.AppValue {\n  public typealias ValueType = GswVal\n  public typealias UnwrappedType = GswVal\n  public typealias Specification = AppIntents.EmptyResolverSpecification<Swift.String>\n  public static var defaultResolverSpecification: AppIntents.EmptyResolverSpecification<Swift.String> { fatalError() }\n  public static var typeDisplayRepresentation: AppIntents.TypeDisplayRepresentation { fatalError() } }",
    ]),
    ("PersistentlyIdentifiable", &[
        "public struct GswPI: AppIntents.PersistentlyIdentifiable {}",
    ]),
    ("InstanceDisplayRepresentable", &[
        "public struct GswIDR: AppIntents.InstanceDisplayRepresentable {\n  public var displayRepresentation: AppIntents.DisplayRepresentation { fatalError() } }",
    ]),
    ("EntityQuery", &[
        "public struct GswEntityQuery: AppIntents.EntityQuery {\n  public typealias Entity = GswEntity\n  public typealias Result = [GswEntity]\n  public typealias DefaultValue = GswEntity\n  public init() {}\n  public func entities(for identifiers: [Swift.String]) async throws -> [GswEntity] { [] }\n}\npublic struct GswEntity { public var id: Swift.String { \"\" } }\nextension GswEntity: AppIntents.AppEntity {\n  public typealias ValueType = GswEntity\n  public typealias UnwrappedType = GswEntity\n  public typealias Specification = AppIntents.EmptyResolverSpecification<GswEntity>\n  public static var typeDisplayRepresentation: AppIntents.TypeDisplayRepresentation { fatalError() }\n  public var displayRepresentation: AppIntents.DisplayRepresentation { fatalError() }\n  public static var defaultQuery: GswEntityQuery { GswEntityQuery() } }",
    ]),
    ("IndexedEntity", &[
        "public struct GswIdxEntity: AppIntents.AppEntity, AppIntents.IndexedEntity {\n  public typealias ValueType = GswIdxEntity\n  public typealias UnwrappedType = GswIdxEntity\n  public typealias Specification = AppIntents.EmptyResolverSpecification<GswIdxEntity>\n  public var id: Swift.String { \"\" }\n  public static var typeDisplayRepresentation: AppIntents.TypeDisplayRepresentation { fatalError() }\n  public var displayRepresentation: AppIntents.DisplayRepresentation { fatalError() }\n  public static var defaultQuery: GswIdxQuery { GswIdxQuery() } }\npublic struct GswIdxQuery: AppIntents.EntityQuery {\n  public typealias Entity = GswIdxEntity\n  public typealias Result = [GswIdxEntity]\n  public typealias DefaultValue = GswIdxEntity\n  public init() {}\n  public func entities(for identifiers: [Swift.String]) async throws -> [GswIdxEntity] { [] }\n  public func results() async throws -> [GswIdxEntity] { [] } }",
    ]),
    ("MessageAuthenticationCode", &[
        "public struct GswMAC: CryptoKit.MessageAuthenticationCode {\n  public var byteCount: Int { 0 }\n  public struct Iter: IteratorProtocol { public mutating func next() -> UInt8? { nil } }\n  public func makeIterator() -> Iter { Iter() }\n  public func hash(into hasher: inout Hasher) {}\n  public func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R { try body(UnsafeRawBufferPointer(start: nil, count: 0)) } }",
    ]),
    ("Digest", &[
        "public struct GswDigest: CryptoKit.Digest {\n  public static let byteCount: Int = 0\n  public struct Iter: IteratorProtocol { public mutating func next() -> UInt8? { nil } }\n  public func makeIterator() -> Iter { Iter() }\n  public func hash(into hasher: inout Hasher) {}\n  public func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R { try body(UnsafeRawBufferPointer(start: nil, count: 0)) } }",
    ]),
    ("PreviewRegistry", &[
        "public struct GswPreviewReg: DeveloperToolsSupport.PreviewRegistry {\n  public static var fileID: String { \"\" }\n  public static var line: Int { 0 }\n  public static var column: Int { 0 }\n  @MainActor public static func makePreview() throws -> DeveloperToolsSupport.Preview { fatalError() } }",
    ]),
    ("GlobalActor", &[
        "public struct GswGA: GlobalActor { public typealias ActorType = MainActor; public static let shared = MainActor.shared }",
    ]),
    ("BinaryInteger", &[
        "public struct GswBin: Swift.BinaryInteger {\n  public typealias Magnitude = GswBin\n  public typealias Words = [UInt]\n  public typealias IntegerLiteralType = Int\n  public var magnitude: GswBin { self }\n  public var words: [UInt] { [] }\n  public var _lowWord: UInt { 0 }\n  public var bitWidth: Int { 0 }\n  public var trailingZeroBitCount: Int { 0 }\n  public static var isSigned: Bool { true }\n  public init() {}\n  public init(integerLiteral value: Int) { self.init() }\n  public init<T>(_ source: T) where T: BinaryInteger { self.init() }\n  public init<T>(_ source: T) where T: BinaryFloatingPoint { self.init() }\n  public init?<T>(exactly source: T) where T: BinaryInteger { self.init() }\n  public init?<T>(exactly source: T) where T: BinaryFloatingPoint { self.init() }\n  public init<T>(truncatingIfNeeded source: T) where T: BinaryInteger { self.init() }\n  public init<T>(clamping source: T) where T: BinaryInteger { self.init() }\n  public static func == (a: GswBin, b: GswBin) -> Bool { true }\n  public static func < (a: GswBin, b: GswBin) -> Bool { false }\n  public static var zero: GswBin { GswBin() }\n  public static func + (a: GswBin, b: GswBin) -> GswBin { a }\n  public static func += (a: inout GswBin, b: GswBin) {}\n  public static func - (a: GswBin, b: GswBin) -> GswBin { a }\n  public static func -= (a: inout GswBin, b: GswBin) {}\n  public static func * (a: GswBin, b: GswBin) -> GswBin { a }\n  public static func *= (a: inout GswBin, b: GswBin) {}\n  public static func / (a: GswBin, b: GswBin) -> GswBin { a }\n  public static func /= (a: inout GswBin, b: GswBin) {}\n  public static func % (a: GswBin, b: GswBin) -> GswBin { a }\n  public static func %= (a: inout GswBin, b: GswBin) {}\n  public prefix static func ~ (a: GswBin) -> GswBin { a }\n  public static func & (a: GswBin, b: GswBin) -> GswBin { a }\n  public static func &= (a: inout GswBin, b: GswBin) {}\n  public static func | (a: GswBin, b: GswBin) -> GswBin { a }\n  public static func |= (a: inout GswBin, b: GswBin) {}\n  public static func ^ (a: GswBin, b: GswBin) -> GswBin { a }\n  public static func ^= (a: inout GswBin, b: GswBin) {}\n  public static func >> <RHS>(a: GswBin, b: RHS) -> GswBin where RHS: BinaryInteger { a }\n  public static func >>= <RHS>(a: inout GswBin, b: RHS) where RHS: BinaryInteger {}\n  public static func << <RHS>(a: GswBin, b: RHS) -> GswBin where RHS: BinaryInteger { a }\n  public static func <<= <RHS>(a: inout GswBin, b: RHS) where RHS: BinaryInteger {}\n  public func _binaryLogarithm() -> Int { 0 }\n  public func quotientAndRemainder(dividingBy rhs: GswBin) -> (quotient: GswBin, remainder: GswBin) { (self, self) }\n  public func isMultiple(of other: GswBin) -> Bool { true } }",
    ]),
];
pub const RUNTIME: &[(&str, &str)] = &[
    ("_swift_dynamicCastClassUnconditional", "final class C {}\npublic func probe(_ x: AnyObject) -> AnyObject { x as! C }"),
    ("_swift_getAtKeyPath", "public func probe<R, V>(_ r: R, _ k: KeyPath<R, V>) -> V { r[keyPath: k] }"),
    ("_swift_setAtWritableKeyPath", "public func probe<R, V>(_ r: inout R, _ k: WritableKeyPath<R, V>, _ v: V) { r[keyPath: k] = v }"),
    ("_swift_setAtReferenceWritableKeyPath", "public func probe<R, V>(_ r: R, _ k: ReferenceWritableKeyPath<R, V>, _ v: V) { r[keyPath: k] = v }"),
    ("_swift_getObjCClassFromObject", "// swiftc: -O\nimport Foundation\npublic final class Box<T>: NSObject { let v: T; init(_ v: T) { self.v = v } }\n@inline(never) public func probe(_ b: Box<Int>) -> AnyObject { type(of: b) as AnyObject }"),
    ("_swift_getAssociatedConformanceWitness", "public func probe<C: Collection>(_ c: C) -> Bool { c.startIndex < c.endIndex }"),
    ("_swift_projectBox", "// swiftc: -O\npublic indirect enum L<T> { case e; case c(T, L<T>) }\npublic func probe<T>(_ l: L<T>) -> T? { if case .c(let x, _) = l { return x }; return nil }"),
    ("_swift_isUniquelyReferenced_native", "// swiftc: -O\npublic final class C {}\npublic func probe(_ c: inout C?) -> Bool { isKnownUniquelyReferenced(&c) }"),
    ("_swift_isUniquelyReferenced_nonNull_native", "// swiftc: -O\npublic final class C {}\npublic func probe(_ c: inout C) -> Bool { isKnownUniquelyReferenced(&c) }"),
    ("_swift_isClassType", "// swiftc: -O\n@inline(never) public func probe<T>(_ x: T) -> [T] { [x, x] }"),
    ("_swift_copyKeyPathTrivialIndices", "public struct S { public subscript(i: Int) -> Int { i } }\npublic func probe() -> AnyKeyPath { \\S.[3] }"),
    ("_swift_allocObject", "public final class C { var x = 1 }\npublic func probe() -> AnyObject { C() }"),
    ("_swift_retain", "public final class C {}\npublic func probe(_ c: C) -> (C, C) { (c, c) }"),
    ("_swift_release", "// swiftc: -O\npublic final class C { var x = 1 }\n@inline(never) public func mk() -> C { C() }\npublic func probe() -> Int { let c = mk(); return c.x }"),
    ("_swift_beginAccess", "public final class C { public var x = 0 }\npublic func probe(_ c: C) { c.x += 1 }"),
    ("_swift_endAccess", "public final class C { public var x = 0 }\npublic func probe(_ c: C) { c.x += 1 }"),
    ("_swift_bridgeObjectRetain", "public func probe(_ s: String) -> (String, String) { (s, s) }"),
    ("_swift_bridgeObjectRelease", "// swiftc: -O\n@inline(never) public func ms() -> String { String(repeating: \"a\", count: 40) }\npublic func probe() -> Int { ms().utf8.count }"),
    ("_swift_errorRetain", "public func probe(_ e: Error) -> (Error, Error) { (e, e) }"),
    ("_swift_unknownObjectRetain", "public func probe(_ x: AnyObject) -> (AnyObject, AnyObject) { (x, x) }"),
    ("_swift_unknownObjectRelease", "// swiftc: -O\npublic final class C { var x = 1 }\n@inline(never) public func mo() -> AnyObject { C() as AnyObject }\npublic func probe() -> Int { let o = mo(); return ObjectIdentifier(o).hashValue }"),
    ("_swift_getObjectType", "public func probe(_ x: AnyObject) -> AnyObject.Type { type(of: x) }"),
    ("_swift_dynamicCast", "public func probe<T>(_ x: Any) -> T? { x as? T }"),
    ("_swift_dynamicCastObjCClass", "import Foundation\npublic func probe(_ x: AnyObject) -> NSString? { x as? NSString }"),
    ("_swift_getObjCClassMetadata", "import Foundation\npublic func probe() -> Any.Type { NSString.self }"),
    ("_swift_getWitnessTable", "// swiftc: -O\n@inline(never) public func eq<E: Equatable>(_ a: E, _ b: E) -> Bool { a == b }\npublic func probe<T: Equatable>(_ x: [T], _ y: [T]) -> Bool { eq(x, y) }"),
    ("_swift_once", "public let g = [1, 2, 3].map { $0 * 2 }\npublic func probe() -> Int { g.count }"),
    ("_swift_arrayDestroy", "// swiftc: -O\npublic func probe(_ q: UnsafeMutablePointer<String>, _ n: Int) { q.deinitialize(count: n) }"),
    ("_swift_deallocClassInstance", "public final class C { var x = 1 }"),
    ("_swift_deallocObject", "public func probe() -> () -> Int { var x = 0; return { x += 1; return x } }"),
    ("_swift_getTypeByMangledNameInContext", "// swiftc: -O\npublic func probe() -> Any.Type { [Int: [String]].self }"),
    ("_swift_getTypeByMangledNameInContextInMetadataState", "public func probe() -> Int { [1, 2, 3].lazy.map { $0 * 2 }.count }"),
    ("_swift_initStackObject", "// swiftc: -O\npublic final class D { var x = 1; deinit { print(\"d\", x) } }\n@inline(never) public func use(_ d: D) -> Int { d.x }\npublic func probe() -> Int { let c = D(); return use(c) }\npublic func probe2() -> Int { let c = D(); c.x = 3; return c.x }"),
    ("_swift_setDeallocating", "// swiftc: -O\npublic final class D { var x = 1; deinit { print(\"d\", x) } }\n@inline(never) public func use(_ d: D) -> Int { d.x }\npublic func probe() -> Int { let c = D(); return use(c) }"),
    ("__swift_stdlib_operatingSystemVersion", "import SwiftShims\npublic func probe() -> Int { _swift_stdlib_operatingSystemVersion().majorVersion }"),
];
