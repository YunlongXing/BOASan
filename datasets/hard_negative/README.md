# BOASan Hard-Negative Corner Cases

These cases are expected to run without BOASan reports. They exercise legal C idioms that resemble field-sensitive accesses.

| Case | Feature | Expected |
| --- | --- | --- |
| `flexible_array_member_safe` | flexible array member | no report |
| `tail_padding_object_init_safe` | whole-object initialization and padding | no report |
| `packed_struct_safe` | packed struct | no report |
| `nested_struct_safe` | nested struct field | no report |
| `union_overlay_safe` | union overlay | no report |
| `array_of_struct_boundary_safe` | array-of-struct boundary-safe access | no report |
| `scalar_neighbor_fixed_write_safe` | fixed scalar neighbor access | no report |
| `exact_memcpy_field_safe` | bulk copy exactly within field | no report |
| `pointer_field_neighbor_safe` | pointer field next to array field | no report |
| `aligned_struct_safe` | explicit alignment | no report |
| `custom_allocator_safe` | custom allocator wrapper | no report |
| `safe_strncpy_nul_padded` | string copy within field | no report |
| `realloc_grow_flexible_array_safe` | realloc-grown flexible array member | no report |
| `gnu_zero_length_array_safe` | GNU zero-length trailing array | no report |
| `bitfield_neighbor_safe` | bitfield neighbor next to array | no report |
| `anonymous_union_safe` | anonymous union with array member | no report |
| `whole_object_copy_safe` | whole-object copy | no report |
| `struct_assignment_safe` | compiler-generated struct assignment | no report |
| `memmove_overlap_within_field_safe` | overlapping memmove inside one field | no report |
| `snprintf_bounded_safe` | bounded snprintf within field | no report |
| `wrapper_memcpy_exact_safe` | exact copy through wrapper | no report |
| `volatile_index_bounded_safe` | bounded volatile index | no report |
| `two_arrays_independent_safe` | two adjacent arrays with in-field writes | no report |
| `matrix_field_safe` | two-dimensional array field | no report |
| `nested_array_of_struct_safe` | nested array-of-struct in-field write | no report |
| `designated_init_heap_copy_safe` | designated initializer copied to heap | no report |
| `calloc_zero_init_safe` | calloc zero initialization | no report |
| `alloca_stack_buffer_safe` | alloca object with safe field write | no report |
| `vla_stack_copy_safe` | VLA bounded copy | no report |
| `pointer_arithmetic_in_field_safe` | pointer arithmetic inside field | no report |
| `uint64_scalar_neighbor_safe` | 64-bit scalar neighbor | no report |
| `short_field_exact_write_safe` | short array field exact boundary write | no report |
| `suffix_array_safe` | array field after scalar prefix | no report |
| `memcpy_second_array_exact_safe` | exact copy to second adjacent array | no report |
| `memcmp_within_field_safe` | read-only bounded comparison | no report |
| `nested_union_member_safe` | nested union member access | no report |
| `bounded_loop_with_sizeof_safe` | loop bounded by sizeof field | no report |
| `bounded_loop_with_runtime_len_safe` | loop bounded by runtime length below field size | no report |
| `field_address_escape_no_write_safe` | field address escapes to read-only helper | no report |
| `safe_memset_partial_field` | partial memset inside field | no report |
| `safe_memcpy_offset_subfield` | offset copy within larger field | no report |

Suggested Linux run:

```sh
python3 -m boasan.cli hard-negative-suite --out datasets/hard_negative
./scripts/run_hard_negative_suite.sh datasets/hard_negative out/hard-negative-v1
```
