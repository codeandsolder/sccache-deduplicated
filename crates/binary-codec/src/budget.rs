//! Resource limits for Serde's schema-driven postcard decoder.
//! No wire-provided collection length is used to reserve memory.

use serde::de::{self, DeserializeSeed, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor};
use std::{cell::Cell, mem::size_of};

const MAX_DEPTH: usize = 128;

pub(super) struct Budget {
    steps: Cell<u64>,
    allocation: Cell<u64>,
    owned: bool,
}

impl Budget {
    pub(super) fn new(bytes: u64, owned: bool) -> Self {
        Self {
            // Fixed schema fields may occupy no bytes; allow bounded structural
            // amplification but never unbounded zero-width sequences.
            steps: Cell::new(bytes.saturating_mul(8).saturating_add(1024)),
            // Charge decoded collection element storage, not merely wire bytes.
            allocation: Cell::new(bytes.saturating_mul(32).saturating_add(65536).min(1 << 30)),
            owned,
        }
    }

    fn debit<E: de::Error>(counter: &Cell<u64>, cost: u64) -> Result<(), E> {
        let remaining = counter
            .get()
            .checked_sub(cost)
            .ok_or_else(|| E::custom("native codec decode budget exhausted"))?;
        counter.set(remaining);
        Ok(())
    }

    fn charge_allocation<E: de::Error>(&self, bytes: usize) -> Result<(), E> {
        Self::debit(&self.allocation, bytes as u64)
    }

    fn enter<E: de::Error>(&self, depth: usize) -> Result<(), E> {
        if depth > MAX_DEPTH {
            return Err(E::custom("native codec nesting limit"));
        }
        Self::debit(&self.steps, 1)
    }
}

pub(super) struct Guard<'a, D> {
    inner: D,
    budget: &'a Budget,
    depth: usize,
}

impl<'a, D> Guard<'a, D> {
    pub(super) const fn new(inner: D, budget: &'a Budget) -> Self {
        Self {
            inner,
            budget,
            depth: 0,
        }
    }
}

struct GuardVisitor<'a, V> {
    inner: V,
    budget: &'a Budget,
    depth: usize,
    dynamic: bool,
}

macro_rules! guarded_methods {
    ($($method:ident($($arg:ident: $ty:ty),*) => $dynamic:expr;)*) => {$(
        fn $method<V: Visitor<'de>>(self, $($arg: $ty,)* visitor: V) -> Result<V::Value, Self::Error> {
            self.budget.enter::<Self::Error>(self.depth)?;
            self.inner.$method($($arg,)* GuardVisitor {
                inner: visitor,
                budget: self.budget,
                depth: self.depth + 1,
                dynamic: $dynamic,
            })
        }
    )*};
}

impl<'de, D: de::Deserializer<'de>> de::Deserializer<'de> for Guard<'_, D> {
    type Error = D::Error;

    guarded_methods! {
        deserialize_any() => false;
        deserialize_bool() => false;
        deserialize_i8() => false;
        deserialize_i16() => false;
        deserialize_i32() => false;
        deserialize_i64() => false;
        deserialize_i128() => false;
        deserialize_u8() => false;
        deserialize_u16() => false;
        deserialize_u32() => false;
        deserialize_u64() => false;
        deserialize_u128() => false;
        deserialize_f32() => false;
        deserialize_f64() => false;
        deserialize_char() => false;
        deserialize_string() => false;
        deserialize_byte_buf() => false;
        deserialize_option() => false;
        deserialize_unit() => false;
        deserialize_unit_struct(name: &'static str) => false;
        deserialize_newtype_struct(name: &'static str) => false;
        deserialize_seq() => true;
        deserialize_tuple(len: usize) => false;
        deserialize_tuple_struct(name: &'static str, len: usize) => false;
        deserialize_map() => true;
        deserialize_struct(name: &'static str, fields: &'static [&'static str]) => false;
        deserialize_enum(name: &'static str, variants: &'static [&'static str]) => false;
        deserialize_identifier() => false;
        deserialize_ignored_any() => false;
    }

    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        if self.budget.owned {
            return self.deserialize_string(visitor);
        }
        self.budget.enter::<Self::Error>(self.depth)?;
        self.inner.deserialize_str(GuardVisitor {
            inner: visitor,
            budget: self.budget,
            depth: self.depth + 1,
            dynamic: false,
        })
    }

    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        if self.budget.owned {
            return self.deserialize_byte_buf(visitor);
        }
        self.budget.enter::<Self::Error>(self.depth)?;
        self.inner.deserialize_bytes(GuardVisitor {
            inner: visitor,
            budget: self.budget,
            depth: self.depth + 1,
            dynamic: false,
        })
    }

    fn is_human_readable(&self) -> bool {
        false
    }
}

impl<'de, V: Visitor<'de>> Visitor<'de> for GuardVisitor<'_, V> {
    type Value = V::Value;
    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.inner.expecting(formatter)
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Self::Value, E> {
        self.inner.visit_bool(value)
    }
    fn visit_i8<E: de::Error>(self, value: i8) -> Result<Self::Value, E> {
        self.inner.visit_i8(value)
    }
    fn visit_i16<E: de::Error>(self, value: i16) -> Result<Self::Value, E> {
        self.inner.visit_i16(value)
    }
    fn visit_i32<E: de::Error>(self, value: i32) -> Result<Self::Value, E> {
        self.inner.visit_i32(value)
    }
    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
        self.inner.visit_i64(value)
    }
    fn visit_i128<E: de::Error>(self, value: i128) -> Result<Self::Value, E> {
        self.inner.visit_i128(value)
    }
    fn visit_u8<E: de::Error>(self, value: u8) -> Result<Self::Value, E> {
        self.inner.visit_u8(value)
    }
    fn visit_u16<E: de::Error>(self, value: u16) -> Result<Self::Value, E> {
        self.inner.visit_u16(value)
    }
    fn visit_u32<E: de::Error>(self, value: u32) -> Result<Self::Value, E> {
        self.inner.visit_u32(value)
    }
    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
        self.inner.visit_u64(value)
    }
    fn visit_u128<E: de::Error>(self, value: u128) -> Result<Self::Value, E> {
        self.inner.visit_u128(value)
    }
    fn visit_f32<E: de::Error>(self, value: f32) -> Result<Self::Value, E> {
        self.inner.visit_f32(value)
    }
    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Self::Value, E> {
        self.inner.visit_f64(value)
    }
    fn visit_char<E: de::Error>(self, value: char) -> Result<Self::Value, E> {
        self.inner.visit_char(value)
    }
    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
        self.budget.charge_allocation::<E>(value.len())?;
        self.inner.visit_str(value)
    }
    fn visit_borrowed_str<E: de::Error>(self, value: &'de str) -> Result<Self::Value, E> {
        self.budget.charge_allocation::<E>(value.len())?;
        self.inner.visit_borrowed_str(value)
    }
    fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
        self.budget.charge_allocation::<E>(value.len())?;
        self.inner.visit_string(value)
    }
    fn visit_bytes<E: de::Error>(self, value: &[u8]) -> Result<Self::Value, E> {
        self.budget.charge_allocation::<E>(value.len())?;
        self.inner.visit_bytes(value)
    }
    fn visit_borrowed_bytes<E: de::Error>(self, value: &'de [u8]) -> Result<Self::Value, E> {
        self.budget.charge_allocation::<E>(value.len())?;
        self.inner.visit_borrowed_bytes(value)
    }
    fn visit_byte_buf<E: de::Error>(self, value: Vec<u8>) -> Result<Self::Value, E> {
        self.budget.charge_allocation::<E>(value.len())?;
        self.inner.visit_byte_buf(value)
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        self.inner.visit_none()
    }
    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        self.inner.visit_unit()
    }
    fn visit_some<D: de::Deserializer<'de>>(self, inner: D) -> Result<Self::Value, D::Error> {
        self.inner.visit_some(Guard {
            inner,
            budget: self.budget,
            depth: self.depth,
        })
    }
    fn visit_newtype_struct<D: de::Deserializer<'de>>(
        self,
        inner: D,
    ) -> Result<Self::Value, D::Error> {
        self.inner.visit_newtype_struct(Guard {
            inner,
            budget: self.budget,
            depth: self.depth,
        })
    }
    fn visit_seq<A: SeqAccess<'de>>(self, inner: A) -> Result<Self::Value, A::Error> {
        self.inner.visit_seq(GuardAccess {
            inner,
            budget: self.budget,
            depth: self.depth,
            dynamic: self.dynamic,
        })
    }
    fn visit_map<A: MapAccess<'de>>(self, inner: A) -> Result<Self::Value, A::Error> {
        self.inner.visit_map(GuardAccess {
            inner,
            budget: self.budget,
            depth: self.depth,
            dynamic: true,
        })
    }
    fn visit_enum<A: EnumAccess<'de>>(self, inner: A) -> Result<Self::Value, A::Error> {
        self.inner.visit_enum(GuardAccess {
            inner,
            budget: self.budget,
            depth: self.depth,
            dynamic: false,
        })
    }
}

struct GuardSeed<'a, S> {
    inner: S,
    budget: &'a Budget,
    depth: usize,
    dynamic: bool,
}

impl<'de, S: DeserializeSeed<'de>> DeserializeSeed<'de> for GuardSeed<'_, S> {
    type Value = S::Value;

    fn deserialize<D: de::Deserializer<'de>>(self, inner: D) -> Result<Self::Value, D::Error> {
        // Charge even zero-width elements, independently of their encoding.
        self.budget.enter::<D::Error>(self.depth)?;
        if self.dynamic {
            self.budget
                .charge_allocation::<D::Error>(size_of::<Self::Value>().max(1).saturating_mul(2))?;
        }
        self.inner.deserialize(Guard {
            inner,
            budget: self.budget,
            depth: self.depth,
        })
    }
}

struct GuardAccess<'a, A> {
    inner: A,
    budget: &'a Budget,
    depth: usize,
    dynamic: bool,
}

impl<'a, A> GuardAccess<'a, A> {
    const fn seed<S>(&self, inner: S) -> GuardSeed<'a, S> {
        GuardSeed {
            inner,
            budget: self.budget,
            depth: self.depth,
            dynamic: self.dynamic,
        }
    }
}

impl<'de, A: SeqAccess<'de>> SeqAccess<'de> for GuardAccess<'_, A> {
    type Error = A::Error;

    fn next_element_seed<S: DeserializeSeed<'de>>(
        &mut self,
        seed: S,
    ) -> Result<Option<S::Value>, Self::Error> {
        let seed = self.seed(seed);
        self.inner.next_element_seed(seed)
    }

    fn size_hint(&self) -> Option<usize> {
        if self.dynamic {
            None
        } else {
            self.inner.size_hint()
        }
    }
}

impl<'de, A: MapAccess<'de>> MapAccess<'de> for GuardAccess<'_, A> {
    type Error = A::Error;

    fn next_key_seed<S: DeserializeSeed<'de>>(
        &mut self,
        seed: S,
    ) -> Result<Option<S::Value>, Self::Error> {
        let seed = self.seed(seed);
        self.inner.next_key_seed(seed)
    }
    fn next_value_seed<S: DeserializeSeed<'de>>(
        &mut self,
        seed: S,
    ) -> Result<S::Value, Self::Error> {
        let seed = self.seed(seed);
        self.inner.next_value_seed(seed)
    }
    // Never use an untrusted count to preallocate a map.
}

impl<'a, 'de, A: EnumAccess<'de>> EnumAccess<'de> for GuardAccess<'a, A> {
    type Error = A::Error;
    type Variant = GuardAccess<'a, A::Variant>;

    fn variant_seed<S: DeserializeSeed<'de>>(
        self,
        seed: S,
    ) -> Result<(S::Value, Self::Variant), Self::Error> {
        let seed = self.seed(seed);
        let (tag, inner) = self.inner.variant_seed(seed)?;
        Ok((
            tag,
            GuardAccess {
                inner,
                budget: self.budget,
                depth: self.depth,
                dynamic: false,
            },
        ))
    }
}

impl<'de, A: VariantAccess<'de>> VariantAccess<'de> for GuardAccess<'_, A> {
    type Error = A::Error;

    fn unit_variant(self) -> Result<(), Self::Error> {
        self.inner.unit_variant()
    }
    fn newtype_variant_seed<S: DeserializeSeed<'de>>(
        self,
        seed: S,
    ) -> Result<S::Value, Self::Error> {
        let seed = self.seed(seed);
        self.inner.newtype_variant_seed(seed)
    }
    fn tuple_variant<V: Visitor<'de>>(self, len: usize, inner: V) -> Result<V::Value, Self::Error> {
        self.inner.tuple_variant(
            len,
            GuardVisitor {
                inner,
                budget: self.budget,
                depth: self.depth,
                dynamic: false,
            },
        )
    }
    fn struct_variant<V: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        inner: V,
    ) -> Result<V::Value, Self::Error> {
        self.inner.struct_variant(
            fields,
            GuardVisitor {
                inner,
                budget: self.budget,
                depth: self.depth,
                dynamic: false,
            },
        )
    }
}
