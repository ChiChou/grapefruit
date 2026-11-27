# Foundation predicate and expression inspection

The Predicates tool constructs an `NSPredicate` or `NSExpression` from user-supplied Foundation format inside the connected iOS process. It returns a semantic graph with branches that expand and collapse in place. Construction is isolated from hook capture so using the explorer does not create its own capture noise. The explorer never calls `evaluateWithObject:` or `expressionValueWithObject:context:`.

Traversal follows only documented predicate and expression relationships: compound subpredicates, comparison operands, function receiver and arguments, aggregate members, set operands, subquery collection and predicate, and conditional branches. Arbitrary constant objects are summarized as leaves. Repeated native objects become references instead of being visited again. Key-path, function and block expressions receive explicit behavior markers in the graph.

The detail presets are bounded:

| Preset | Depth | Nodes | Collection children | Text per value |
| --- | ---: | ---: | ---: | ---: |
| Compact | 4 | 100 | 12 | 160 |
| Standard | 7 | 300 | 40 | 320 |
| Deep | 10 | 800 | 100 | 640 |

Hook Templates exposes the built-in `expression` group with separate Construction and Evaluation branches. Construction covers the public predicate and expression format factories, common factories, secure-coder initializers, substitution, comparison predicates and compound predicates. Evaluation discovers loaded `NSPredicate` and `NSExpression` subclasses and hooks distinct implementations of `evaluateWithObject:`, `evaluateWithObject:substitutionVariables:` and `expressionValueWithObject:context:`. One completion event is emitted per observed call. Expression results retain only the result class and pointer; arbitrary returned objects are not converted to descriptions.

The explorer limits input to 4,096 characters. Hook capture is opt-in in Hook Templates and includes a native call stack, so it should be enabled only for the period under test.
