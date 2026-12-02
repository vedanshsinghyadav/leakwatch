import type { ComponentPropsWithoutRef, ReactNode } from 'react';
import { Button } from '@animate-ui/react/primitives/buttons/button';
import { scale } from '@animate-ui/react/utils/motion';

interface PillButtonProps
  extends Omit<ComponentPropsWithoutRef<typeof Button>, 'children' | 'asChild'> {
  variant?: 'dark' | 'light' | 'accent' | 'frosted';
  size?: 'sm' | 'md' | 'lg';
  iconLeft?: ReactNode;
  iconRight?: ReactNode;
  children: string;
}

export function PillButton({
  variant = 'dark',
  size = 'md',
  iconLeft,
  iconRight,
  className = '',
  children,
  ...rest
}: PillButtonProps) {
  const variantClasses =
    variant === 'dark'
      ? 'bg-[#09090B] text-white border border-[#09090B] shadow-[0_8px_20px_-6px_rgba(9,9,11,0.35)] hover:bg-[#18181B]'
      : variant === 'accent'
        ? 'bg-[#2559ED] text-white border border-[#2559ED] shadow-[0_8px_20px_-6px_rgba(37,89,237,0.4)] hover:bg-[#1D4ED8]'
        : variant === 'frosted'
          ? 'bg-white/15 text-white border border-white/25 backdrop-blur-md hover:bg-white/25'
          : 'bg-white text-[#09090B] border border-[#E4E4E7] shadow-xs hover:border-[#09090B]/40 hover:bg-[#FAFAFA]';

  const sizeClasses =
    size === 'sm'
      ? 'h-9 px-4 text-xs'
      : size === 'lg'
        ? 'h-[52px] px-6 text-sm'
        : 'h-10 px-5 text-[13px]';

  return (
    <Button
      tapScale={scale.press}
      className={`group inline-flex cursor-pointer items-center justify-center gap-2 rounded-full font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-55 ${variantClasses} ${sizeClasses} ${className}`}
      {...rest}
    >
      {iconLeft}
      <span className="lw-btn-slide">
        <span className="lw-btn-slide-inner">
          <span>{children}</span>
          <span aria-hidden="true">{children}</span>
        </span>
      </span>
      {iconRight}
    </Button>
  );
}
