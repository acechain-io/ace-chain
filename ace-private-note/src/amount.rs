//! Exact native-amount arithmetic used by the future AIR and its test vectors.

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AmountError {
    #[error("private-note value is not conserved")]
    NotConserved,
    #[error("private-note amount overflow")]
    Overflow,
}

/// Check `sum(inputs) = sum(outputs) + fee + public_amount` without wrapping.
pub fn conserve(
    inputs: &[u64],
    outputs: &[u64],
    fee: u64,
    public_amount: u64,
) -> Result<(), AmountError> {
    let input = inputs.iter().try_fold(0u128, |v, x| {
        v.checked_add(*x as u128).ok_or(AmountError::Overflow)
    })?;
    let output = outputs.iter().try_fold(0u128, |v, x| {
        v.checked_add(*x as u128).ok_or(AmountError::Overflow)
    })?;
    let required = output
        .checked_add(fee as u128)
        .ok_or(AmountError::Overflow)?
        .checked_add(public_amount as u128)
        .ok_or(AmountError::Overflow)?;
    if input == required {
        Ok(())
    } else {
        Err(AmountError::NotConserved)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conservation_is_exact() {
        assert!(conserve(&[8, 5], &[10], 2, 1).is_ok());
        assert_eq!(conserve(&[8], &[7], 0, 0), Err(AmountError::NotConserved));
    }

    #[test]
    fn a_single_unit_either_way_is_rejected() {
        // The invariant is equality, not a bound. One unit short is theft from
        // the pool's solvency; one unit over is minting.
        assert!(conserve(&[100], &[90], 10, 0).is_ok());
        assert_eq!(
            conserve(&[100], &[91], 10, 0),
            Err(AmountError::NotConserved)
        );
        assert_eq!(
            conserve(&[100], &[89], 10, 0),
            Err(AmountError::NotConserved)
        );
        assert_eq!(
            conserve(&[101], &[90], 10, 0),
            Err(AmountError::NotConserved)
        );
        assert_eq!(
            conserve(&[99], &[90], 10, 0),
            Err(AmountError::NotConserved)
        );
    }

    #[test]
    fn every_term_is_counted() {
        // Each of outputs, fee and public amount must be on the spending side.
        // A term dropped from the sum is value created out of nothing.
        assert!(conserve(&[10], &[10], 0, 0).is_ok());
        assert!(conserve(&[10], &[], 10, 0).is_ok(), "fee-only spend");
        assert!(conserve(&[10], &[], 0, 10).is_ok(), "full unshield");
        assert!(
            conserve(&[10], &[4], 3, 3).is_ok(),
            "change, fee and unshield"
        );
        assert_eq!(conserve(&[10], &[10], 1, 0), Err(AmountError::NotConserved));
        assert_eq!(conserve(&[10], &[10], 0, 1), Err(AmountError::NotConserved));
    }

    #[test]
    fn nothing_in_means_nothing_out() {
        assert!(conserve(&[], &[], 0, 0).is_ok());
        assert_eq!(conserve(&[], &[1], 0, 0), Err(AmountError::NotConserved));
        assert_eq!(conserve(&[], &[], 1, 0), Err(AmountError::NotConserved));
        assert_eq!(conserve(&[], &[], 0, 1), Err(AmountError::NotConserved));
        assert_eq!(conserve(&[0], &[], 0, 0), Ok(()));
    }

    #[test]
    fn the_sum_does_not_wrap_at_the_u64_boundary() {
        // Accumulating in u64 would let two maximal inputs wrap to a small
        // number and balance against a small output — value conjured by
        // overflow, which is why the accumulator is u128.
        assert!(conserve(&[u64::MAX, u64::MAX], &[u64::MAX, u64::MAX], 0, 0).is_ok());
        assert_eq!(
            conserve(&[u64::MAX, u64::MAX], &[1], 0, 0),
            Err(AmountError::NotConserved),
            "two maximal inputs must not wrap into a one-unit output"
        );
        assert!(conserve(&[u64::MAX], &[u64::MAX - 1], 1, 0).is_ok());
        assert_eq!(
            conserve(&[u64::MAX], &[u64::MAX], 1, 0),
            Err(AmountError::NotConserved)
        );
    }

    #[test]
    fn a_sum_too_large_for_the_accumulator_is_an_error_not_a_wrap() {
        // u128 holds any realistic sum, so overflow needs a witness far larger
        // than the arity consensus admits. It still must not wrap: reporting
        // Overflow keeps "the sum did not fit" distinct from "the sums differ",
        // and neither is ever silently Ok.
        let huge = vec![u64::MAX; 4];
        assert!(matches!(
            conserve(&huge, &huge, 0, 0),
            Ok(()) | Err(AmountError::Overflow)
        ));
        assert_ne!(conserve(&huge, &[], u64::MAX, u64::MAX), Ok(()));
    }

    #[test]
    fn order_and_splitting_do_not_change_the_verdict() {
        // Conservation is a property of the totals. If arrangement mattered, a
        // spender could shuffle notes until a broken transaction passed.
        assert!(conserve(&[3, 7], &[10], 0, 0).is_ok());
        assert!(conserve(&[7, 3], &[10], 0, 0).is_ok());
        assert!(conserve(&[10], &[7, 3], 0, 0).is_ok());
        assert!(conserve(&[5, 5], &[2, 4, 4], 0, 0).is_ok());
    }
}
