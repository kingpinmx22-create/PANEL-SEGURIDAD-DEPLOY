# Bug Bounty Platform - 2026 Design Guide

## Design Philosophy

Based on 2026 cybersecurity design trends, the platform should balance **technical sophistication with clarity and trust**. The goal is to make complex security processes feel intuitive and accessible.

### Key Principles

1. **Clarity Above Everything** - Clear messaging and structure build trust faster than aesthetics. Visitors should instantly understand what the platform does and how to submit bugs.

2. **Simplicity That Reduces Cognitive Load** - Security is inherently complex; the interface should not be. Clean layouts, generous spacing, and quiet visual systems signal control and stability.

3. **Speed and Performance Signal Security** - Fast-loading pages with optimized animations convey technical competence. This is a credibility signal for a security platform.

4. **Visual Consistency Builds Credibility** - Disciplined typography, predictable layouts, and stable color palettes reinforce professionalism and attention to detail.

5. **Mood Matters: Technical Strength Without Intimidation** - The platform should feel modern and capable without being intimidating or chaotic.

## Color Palette

### Primary Theme: Dark Mode with Neon Accents

For a bug bounty platform targeting security professionals, a dark theme with strategic neon accents communicates technical strength and AI-readiness:

- **Background**: Deep charcoal/near-black (`#0a0e27` or similar)
- **Surface**: Slightly lighter dark (`#1a1f3a`)
- **Primary Accent**: Bright cyan/electric blue (`#00d9ff` or `#0099ff`)
- **Secondary Accent**: Neon green (`#00ff88` or `#39ff14`)
- **Warning/Critical**: Neon red/pink (`#ff006e` or `#ff0055`)
- **Success**: Neon green (`#00ff88`)
- **Text Primary**: Off-white (`#f0f0f0`)
- **Text Secondary**: Light gray (`#a0a0a0`)

### Alternative: Light Mode Option

For accessibility and user preference:

- **Background**: Clean white (`#ffffff`)
- **Surface**: Light gray (`#f5f5f5`)
- **Primary Accent**: Deep blue (`#0066cc`)
- **Text Primary**: Near-black (`#1a1a1a`)

## Typography

### Font Stack

- **Headings**: Modern sans-serif with strong weight (e.g., "Inter", "Outfit", or "Space Grotesk")
  - H1: 48px, 700 weight
  - H2: 32px, 600 weight
  - H3: 24px, 600 weight

- **Body Text**: Clean, readable sans-serif (e.g., "Inter", "Roboto")
  - Regular: 16px, 400 weight
  - Small: 14px, 400 weight
  - Code/Mono: "Fira Code" or "JetBrains Mono"

### Typography Rules

- Use skinny/medium sans-serif fonts for modern feel
- Maintain high contrast between text and background (WCAG AA minimum 4.5:1)
- Generous line-height (1.6-1.8) for readability
- Consistent spacing between text elements

## Layout & Spacing

### Grid System

- Use an 8px base unit for consistent spacing
- Margins/padding: 8px, 16px, 24px, 32px, 48px
- Container max-width: 1200px for desktop
- Responsive breakpoints: 640px (mobile), 1024px (tablet), 1280px (desktop)

### Navigation

- **Public Pages**: Top navigation with clear CTAs
- **Admin Dashboard**: Sidebar navigation for persistent access (using DashboardLayout component)
- Breadcrumb navigation for deep pages
- Clear visual hierarchy for navigation items

## Visual Elements

### Icons

- Use consistent icon library (e.g., Lucide React)
- 24px for primary icons, 16px for secondary
- Stroke weight: 2px for consistency

### Buttons

- Primary: Bright neon accent with dark background
- Secondary: Outlined with accent color
- Hover states: Slightly brighter or with glow effect
- Disabled: Muted appearance

### Cards & Containers

- Subtle border or shadow for depth
- Rounded corners: 8px or 12px
- Consistent padding: 16px-24px

### Animations & Motion

- Micro-interactions for feedback (button hover, form validation)
- Smooth transitions (200-300ms)
- Avoid excessive animations that distract from content
- Use motion to guide user attention, not to impress

## Component Patterns

### Forms

- Clear labels above inputs
- Inline validation feedback
- Error states with helpful messages
- File upload areas with drag-and-drop support
- Progress indicators for multi-step forms

### Data Display

- Clean tables with alternating row colors
- Status badges with color coding (new, reviewing, fixed, rejected)
- Severity indicators (critical, high, medium, low)
- Charts for analytics (using Recharts)

### Modals & Dialogs

- Dark overlay with slight transparency
- Centered content with clear close button
- Keyboard support (ESC to close)

## Accessibility

- **Color Contrast**: Minimum 4.5:1 for text on background
- **Focus States**: Clear, visible focus indicators
- **Keyboard Navigation**: All interactive elements accessible via keyboard
- **Screen Reader Support**: Proper semantic HTML and ARIA labels
- **Motion**: Respect `prefers-reduced-motion` preference
- **Font Sizing**: Minimum 16px for body text

## 2026 Design Trends Applied

1. **Dark Mode with Dynamic Theming** - Primary dark theme with light mode option
2. **Kinetic Typography** - Animated headings and status indicators
3. **Micro-Interactions** - Subtle feedback on user actions
4. **Performance-Driven Design** - Optimized SVG, minimal JavaScript animations
5. **Accessibility-First** - WCAG AA compliance from the start
6. **Variable Fonts** - Bold, adaptable typography for hierarchy

## Implementation Notes

- Use Tailwind CSS 4 with custom theme configuration for consistency
- Leverage shadcn/ui components for accessible, modern UI
- Implement dark mode toggle in settings
- Test all color combinations for accessibility
- Use CSS variables for easy theme switching
- Optimize images and animations for fast loading
