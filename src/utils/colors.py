"""ANSI color codes for terminal output."""


class Colors:
    """ANSI color codes for formatting terminal text."""

    # Text colors
    BLACK = '\033[30m'
    RED = '\033[31m'
    GREEN = '\033[32m'
    YELLOW = '\033[33m'
    BLUE = '\033[34m'
    MAGENTA = '\033[35m'
    CYAN = '\033[36m'
    WHITE = '\033[37m'

    # Background colors
    BG_BLACK = '\033[40m'
    BG_RED = '\033[41m'
    BG_GREEN = '\033[42m'
    BG_YELLOW = '\033[43m'
    BG_BLUE = '\033[44m'
    BG_MAGENTA = '\033[45m'
    BG_CYAN = '\033[46m'
    BG_WHITE = '\033[47m'

    # Text styles
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'

    # Reset
    ENDC = '\033[0m'
    RESET = '\033[0m'

    @classmethod
    def disable(cls):
        """Disable all colors (useful for file output or non-TTY)."""
        for attr in dir(cls):
            if not attr.startswith('_') and attr.isupper():
                setattr(cls, attr, '')

    @classmethod
    def colorize(cls, text: str, color: str) -> str:
        """
        Colorize text with the given color.

        Args:
            text: Text to colorize
            color: Color name (e.g., 'RED', 'GREEN')

        Returns:
            Colorized text
        """
        color_code = getattr(cls, color.upper(), '')
        return f"{color_code}{text}{cls.ENDC}"

    @classmethod
    def success(cls, text: str) -> str:
        """Format text as success (green)."""
        return f"{cls.GREEN}{text}{cls.ENDC}"

    @classmethod
    def error(cls, text: str) -> str:
        """Format text as error (red)."""
        return f"{cls.RED}{text}{cls.ENDC}"

    @classmethod
    def warning(cls, text: str) -> str:
        """Format text as warning (yellow)."""
        return f"{cls.YELLOW}{text}{cls.ENDC}"

    @classmethod
    def info(cls, text: str) -> str:
        """Format text as info (blue)."""
        return f"{cls.BLUE}{text}{cls.ENDC}"

    @classmethod
    def bold(cls, text: str) -> str:
        """Format text as bold."""
        return f"{cls.BOLD}{text}{cls.ENDC}"
